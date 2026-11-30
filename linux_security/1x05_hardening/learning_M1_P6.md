# M1 · P6 — Capstone : Hardening Automation — Learning

> **Scénario :** « The Golden Image ». DataFortress déploie 200 serveurs ce trimestre et la configuration manuelle est interdite. On reçoit une **politique de sécurité** (STIG-2024) écrite en langage courant, et on doit la traduire en un outil, `harden.sh`, qui transforme un Ubuntu 22.04 neuf en **bastion durci**, de façon **modulaire**, **idempotente** et **prouvable** (rapport d'audit).

> **TL;DR**
> 1. Le métier : **politique** (« les mots de passe doivent être forts ») → **contrôle technique** (`minlen=12` dans PAM) → **preuve** (rapport d'audit qui vérifie l'état réel).
> 2. L'architecture : un **point d'entrée**, une **config** (les données), des **bibliothèques** par domaine (la logique), un **log** horodaté, un **rapport**. Idempotent : relancer ne casse rien et ne duplique rien.
> 3. Le danger n°1 du durcissement automatisé : **se verrouiller dehors** (SSH, PAM, suppression de comptes). Chaque changement d'accès se fait dans un ordre sûr, se valide, et se teste avant de fermer la session de secours.

---

## 1. De la politique au contrôle

```mermaid
flowchart LR
    P["Politique<br/>« Les mots de passe<br/>doivent être forts »"] --> S["Standard<br/>STIG / CIS Benchmark<br/>règle I-01"]
    S --> C["Contrôle technique<br/>pam_pwquality minlen=12<br/>minclass=4"]
    C --> I["Implémentation<br/>lib/identity.sh"]
    I --> E["Preuve<br/>audit_report.txt<br/>vérifie l'état réel"]
```

| Terme | Sens |
|---|---|
| **Politique** | Règle écrite en langage courant par l'équipe sécurité |
| **STIG** (*Security Technical Implementation Guide*) | Guides de durcissement du Département de la Défense américain, règle par règle |
| **CIS Benchmarks** | Équivalent civil le plus utilisé : recommandations de durcissement par OS et logiciel |
| **Baseline** | L'ensemble des réglages minimum que tout serveur doit respecter |
| **Golden image** | Image système déjà durcie, à partir de laquelle on déploie tous les serveurs |
| **Bastion host** | Serveur exposé et ultra-durci, souvent le point d'entrée SSH unique vers un réseau interne |

### La politique STIG-2024 traduite

| Règle | Exigence | Contrôle technique | Vérification |
|---|---|---|---|
| N-01 | Deny entrant, allow sortant | `DEFAULT_INPUT=deny`, `DEFAULT_OUTPUT=allow` dans `/etc/hardening/firewall.rules` | `cat /etc/hardening/firewall.rules` |
| N-02 | Seulement SSH (port de la config) et 80/443 | `ALLOW_TCP=<port>` selon `SSH_PORT`, `ALLOW_HTTP`, `ALLOW_HTTPS` | idem |
| N-03 | Pas de routage, pas de ping | `net.ipv4.ip_forward=0`, `net.ipv4.icmp_echo_ignore_all=1` dans `/etc/sysctl.conf` | `sysctl net.ipv4.ip_forward` |
| S-01 | Clés uniquement | `PasswordAuthentication no`, `PubkeyAuthentication yes` | `sshd -T` |
| S-02 | Pas de root en SSH | `PermitRootLogin no` | `sshd -T` |
| I-01 | 12 caractères, 4 classes, 90 jours | `pwquality.conf` + `login.defs` + `chage` | `grep minlen /etc/security/pwquality.conf`, `chage -l user` |
| I-02 | Verrouillage après 5 échecs | `pam_faillock` (`deny=5`) | `faillock --user user` |
| I-03 | Supprimer les UID > 1000 hors sudo/wheel | `userdel` après vérification des groupes | `awk -F: '$3>1000' /etc/passwd` |
| I-04 | Mot de passe root verrouillé | `passwd -l root` | `passwd -S root` (`L`) |
| H-01 | Mises à jour | `apt-get update && apt-get upgrade` non interactif | `apt list --upgradable` |
| H-02 | Retirer telnet, ftp, netcat-traditional | `apt-get purge` | `dpkg -l telnet` |
| H-03 | auditd et fail2ban | `apt-get install` | `systemctl is-active auditd fail2ban` |

---

## 2. Configuration Management vs script ad hoc

| Script ad hoc | Configuration Management |
|---|---|
| Suite de commandes lancées une fois | Description d'un **état désiré** appliqué en boucle |
| Valeurs en dur dans le code | Code générique + données dans une config |
| Relancer peut casser ou dupliquer | **Idempotent** |
| « J'ai lancé la commande » | « Je vérifie que l'état est atteint » |
| Exemple : un `setup.sh` | Exemples : Ansible, Puppet, Chef, SaltStack |

> **Pourquoi les valeurs en dur sont un risque de sécurité ?** Pour changer un port ou une durée, il faut modifier le **code**, donc risquer de casser la logique. Des secrets finissent dans le dépôt Git. Et on ne peut pas réutiliser l'outil pour un autre environnement (staging, prod) sans le dupliquer. La config sépare **ce qu'on veut** (données, modifiables par l'équipe sécu) de **comment on le fait** (code, revu par les ingénieurs).

---

## 3. Architecture du framework

```
hardening/
├── harden.sh          # point d'entrée : vérifs, chargement, orchestration, rapport
├── config/
│   └── harden.cfg     # TOUTES les valeurs : ports, chemins, seuils, listes
└── lib/
    ├── utils.sh       # log(), helpers communs (set_config_value, rapport…)
    ├── network.sh     # N-01 à N-03
    ├── ssh.sh         # S-01, S-02
    ├── identity.sh    # I-01 à I-04
    └── system.sh      # H-01 à H-03
```

### Un point d'entrée robuste

```bash
#!/bin/bash
set -uo pipefail   # -u : une variable non définie (faute de frappe !) = erreur immédiate

[[ $EUID -eq 0 ]] || { echo "This script must be run as root" >&2; exit 1; }

BASE_DIR="$(cd "$(dirname "$(readlink -f "$0")")" && pwd)"   # indépendant du dossier courant

for f in "$BASE_DIR/config/harden.cfg" "$BASE_DIR"/lib/*.sh; do
    [[ -r "$f" ]] || { echo "Missing file: $f" >&2; exit 1; }
    source "$f"
done

log INFO "Hardening framework initialized"
```

| Élément | Pourquoi |
|---|---|
| `$EUID -eq 0` | `EUID` = UID **effectif** : vaut 0 aussi via `sudo` |
| `>&2` + `exit 1` | Erreur sur stderr, code d'échec pour l'appelant |
| `BASE_DIR` | `source ./lib/...` ne marche que si on lance le script **depuis son dossier**. Un chemin absolu marche de partout (cron, systemd, Ansible) |
| `set -u` | Le filet de sécurité contre les **fautes de frappe** : `$FAIL_LOCK_ATTEMPS` au lieu de `$FAIL_LOCK_ATTEMPTS` donne sinon une **chaîne vide silencieuse**, et une règle de sécurité appliquée avec une valeur vide |
| `set -o pipefail` | Un pipe échoue si **une** de ses commandes échoue |

> `set -e` (arrêt à la première erreur) est tentant mais délicat dans un outil de durcissement : on préfère souvent **gérer chaque erreur**, la logger en `[ERROR]` et continuer les autres domaines, pour que le rapport soit complet.

### Logger avec niveaux et horodatage

```bash
log() {   # usage : log LEVEL "message"
    local level="$1"; shift
    printf '%s [%s] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$level" "$*" >> "$LOG_FILE"
}
```

| Niveau | Quand |
|---|---|
| `[INFO]` | Action réussie, état conforme |
| `[WARN]` | Problème non bloquant (paquet déjà absent, mise à jour sautée) |
| `[ERROR]` | Échec : le contrôle n'est pas appliqué → la conformité échoue |

Format : **une ligne par événement**, horodatage en tête (triable, `grep`-able, ingérable par un SIEM).

---

## 4. L'idempotence en pratique

Le problème central : modifier un fichier de config **sans dupliquer** et **sans rater** la ligne si elle n'existe pas.

| Approche | Problème |
|---|---|
| `echo "X=1" >> fichier` | Ajoute un doublon à chaque exécution |
| `sed -i 's/^X=.*/X=1/' fichier` seul | Ne fait **rien** si la ligne n'existe pas (et `sed` renvoie quand même 0 : `sed ... \|\| echo ...` n'ajoute jamais) |
| **Remplacer si présent, sinon ajouter** | La bonne approche |

```bash
# set_config_value FICHIER CLÉ VALEUR SÉPARATEUR
set_config_value() {
    local file="$1" key="$2" value="$3" sep="${4:- }"
    if grep -qE "^[#[:space:]]*${key}[[:space:]=]" "$file"; then
        sed -i -E "s|^[#[:space:]]*${key}[[:space:]=].*|${key}${sep}${value}|" "$file"
    else
        printf '%s%s%s\n' "$key" "$sep" "$value" >> "$file"
    fi
}

set_config_value /etc/ssh/sshd_config PermitRootLogin no " "
set_config_value /etc/sysctl.conf net.ipv4.ip_forward 0 "="
set_config_value /etc/security/pwquality.conf minlen 12 " = "
```

Une seule fonction, réutilisée partout : moins de code, moins de bugs, et chaque domaine reste lisible. Elle gère la ligne commentée (`#PermitRootLogin ...`), la ligne absente (ajout) et la relance (aucun doublon : testé sur deux exécutions consécutives). Le `[[:space:]=]` après la clé évite qu'une clé plus longue (`PermitRootLoginX`) soit modifiée par erreur.

> Attention aux **caractères spéciaux des regex** dans les clés : dans `net.ipv4.ip_forward`, le `.` signifie « n'importe quel caractère ». Ça marche en pratique, mais une clé plus exotique peut matcher une autre ligne. Et une faute de frappe dans le motif (`inet.ipv4` au lieu de `net.ipv4`) fait que la ligne n'est **jamais** remplacée, sans aucune erreur.

### Encore plus idempotent : posséder un fichier entier

Plutôt que d'éditer un fichier partagé, on écrit **son propre fichier** dans un dossier `*.d/` et on l'**écrase** à chaque exécution :

| Fichier partagé | Fichier dédié (drop-in) |
|---|---|
| `/etc/sysctl.conf` | `/etc/sysctl.d/99-hardening.conf` |
| `/etc/ssh/sshd_config` | `/etc/ssh/sshd_config.d/00-hardening.conf` |
| `/etc/sudoers` | `/etc/sudoers.d/hardening` |

`>` réécrit tout le fichier : impossible de dupliquer. C'est aussi ce qu'on fait pour `firewall.rules` (première ligne en `>`, les suivantes en `>>`, ou mieux un seul bloc écrit d'un coup).

---

## 5. Domaine réseau

### Politique de pare-feu (N-01, N-02)

- **Default deny** en entrée : tout est fermé **sauf** ce qui est explicitement autorisé (liste blanche). L'inverse (tout ouvert sauf la liste noire) laisse passer tout ce qu'on a oublié.
- **Allow** en sortie : le serveur peut joindre les dépôts de mises à jour, le DNS, le NTP. Sur un bastion très strict, on filtre aussi la sortie (contre l'exfiltration et les reverse shells).

```bash
{
    echo "DEFAULT_INPUT=deny"
    echo "DEFAULT_OUTPUT=allow"
    echo "ALLOW_TCP=$SSH_PORT"
    [[ "$ALLOW_HTTP"  == "yes" ]] && echo "ALLOW_TCP=80"
    [[ "$ALLOW_HTTPS" == "yes" ]] && echo "ALLOW_TCP=443"
} > "$FIREWALL_RULES_FILE"      # écrit d'un bloc : idempotent
```

La traduction en vrai pare-feu (hors lab) avec UFW :

```bash
ufw default deny incoming
ufw default allow outgoing
ufw allow 2222/tcp     # AVANT d'activer, sinon on coupe SSH
ufw --force enable
```

### Paramètres noyau (N-03)

| Paramètre | Valeur | Effet |
|---|---|---|
| `net.ipv4.ip_forward` | `0` | Le serveur ne route pas les paquets entre interfaces (il ne sert pas de pivot) |
| `net.ipv4.icmp_echo_ignore_all` | `1` | Ne répond pas au ping (moins visible lors d'un balayage réseau) |
| `net.ipv4.conf.all.accept_redirects` | `0` | Refuse les redirections ICMP (anti man-in-the-middle) |
| `net.ipv4.conf.all.rp_filter` | `1` | Rejette les paquets à adresse source usurpée |
| `net.ipv4.tcp_syncookies` | `1` | Résiste aux SYN floods |

| Commande | Effet |
|---|---|
| `sysctl -w clé=val` | Appliqué **maintenant**, perdu au redémarrage |
| Ligne dans `/etc/sysctl.conf` ou `/etc/sysctl.d/*.conf` | **Persistant**, appliqué au boot |
| `sysctl -p` / `sysctl --system` | Recharge les fichiers maintenant |

> Persistant **et** appliqué : on écrit dans le fichier, puis `sysctl -p`. Sinon la machine reste non conforme jusqu'au prochain redémarrage.

---

## 6. Domaine SSH : durcir sans se verrouiller

```mermaid
flowchart TD
    A["1. Vérifier qu'un admin AUTORISÉ<br/>se connecte par CLÉ"] --> B["2. Ouvrir le nouveau port<br/>dans le pare-feu"]
    B --> C["3. Modifier la config<br/>Port, PasswordAuthentication,<br/>PermitRootLogin, AllowUsers"]
    C --> D{"4. sshd -t"}
    D -- "erreur" --> R["Restaurer la sauvegarde<br/>log ERROR"]
    D -- "OK" --> E["5. systemctl reload ssh"]
    E --> F["6. Tester une NOUVELLE connexion<br/>avant de fermer l'ancienne"]
```

| Directive | Rôle |
|---|---|
| `Port 2222` | Port personnalisé (réduit le bruit des scans automatiques, ce n'est pas une vraie protection) |
| `PasswordAuthentication no` | Plus de brute force de mots de passe |
| `PubkeyAuthentication yes` | Clés uniquement |
| `PermitRootLogin no` | Connexion nominative puis `sudo` : traçabilité |
| `AllowUsers alice bob` | Liste blanche des comptes autorisés (`ALLOWED_SSH_USERS`) |

Rappels du projet Identity Management :
- `sed` qui ne fait que **remplacer** n'ajoute pas une directive absente → utiliser `set_config_value`.
- Sur Ubuntu 22.04, `/etc/ssh/sshd_config.d/*.conf` est inclus **en haut** du fichier, et pour sshd **la première valeur lue l'emporte**. Un `50-cloud-init.conf` avec `PasswordAuthentication yes` annule ta config. Solution : écrire ses réglages dans `sshd_config.d/00-hardening.conf` (lu en premier), et vérifier avec `sshd -T`.
- Logger « succès » **après** la validation `sshd -t`, pas avant.

---

## 7. Domaine identité

### Authentification (AuthN) vs Autorisation (AuthZ)

| | **AuthN** — Authentification | **AuthZ** — Autorisation |
|---|---|---|
| Question | **Qui es-tu ?** | **Qu'as-tu le droit de faire ?** |
| Mécanismes | Mot de passe, clé SSH, MFA, PAM `auth` | Permissions fichiers, groupes, sudoers, `AllowUsers` |
| Dans ce projet | Politique de mot de passe, faillock, clés SSH | Nettoyage des comptes, root verrouillé, sudo/wheel |
| Analogie | Montrer son badge à l'entrée | Les portes que le badge ouvre |

L'authentification vient toujours **avant** l'autorisation : on ne peut décider des droits que de quelqu'un d'identifié.

### Politique de mot de passe (I-01)

| Réglage | Où | Piège |
|---|---|---|
| `minlen = 12` | `/etc/security/pwquality.conf` | Nécessite `libpam-pwquality` et le module dans `common-password` |
| `minclass = 4` | idem | 4 classes = majuscule, minuscule, chiffre, spécial |
| `PASS_MAX_DAYS 90` | `/etc/login.defs` | **Ne s'applique qu'aux comptes créés ensuite** |
| Comptes existants | `chage -M 90 user` | À boucler sur les utilisateurs humains |

### Verrouillage après échecs (I-02) : l'ordre PAM est vital

Paramètres dans `/etc/security/faillock.conf` (`deny = 5`, `unlock_time = 1800`), puis la pile `auth` de `/etc/pam.d/common-auth` dans **cet ordre exact** :

```
auth  required                     pam_faillock.so preauth
auth  [success=1 default=ignore]   pam_unix.so nullok
auth  [default=die]                pam_faillock.so authfail
auth  sufficient                   pam_faillock.so authsucc
auth  requisite                    pam_deny.so
auth  required                     pam_permit.so
```

```mermaid
flowchart TD
    A["preauth : compte déjà verrouillé ?"] --> U{"pam_unix<br/>mot de passe correct ?"}
    U -- "oui : success=1<br/>saute 1 ligne" --> S["authsucc (sufficient)<br/>remet le compteur à 0 → ACCÈS"]
    U -- "non : ignore<br/>ligne suivante" --> F["authfail (default=die)<br/>compteur +1 → REFUS"]
```

> **Pourquoi l'ordre est critique** : `success=1` signifie « en cas de succès, saute la ligne suivante ». Si on inverse les lignes `authfail` et `authsucc`, la logique s'inverse : un **bon** mot de passe saute sur `authfail` (refusé), et un **mauvais** mot de passe tombe sur `authsucc`, qui est `sufficient` → **accès accordé avec n'importe quel mot de passe**. Testé avec `pamtester` : avec l'ordre inversé, un mot de passe faux est accepté et le bon est refusé. Une erreur d'ordre dans PAM peut transformer un contrôle de sécurité en porte ouverte.

Insérer avec `sed` en mode `a` (append après une ligne) empile à l'envers : la **dernière** insertion se retrouve **juste après** la ligne de référence. Pour obtenir `authfail` puis `authsucc`, il faut insérer `authsucc` en premier, puis `authfail`. Et toujours tester :

```bash
apt-get install pamtester
pamtester login alice authenticate     # avec le bon puis un mauvais mot de passe
faillock --user alice                  # voir le compteur d'échecs
faillock --user alice --reset          # déverrouiller
```

> Sur Ubuntu, `pam-auth-update` régénère les fichiers `common-*` : des modifications faites à la main avec `sed` peuvent être écrasées lors d'une mise à jour. La méthode propre passe par un profil `pam-auth-update`. Dans tous les cas : sauvegarde du fichier et session root ouverte pendant les tests.

### Nettoyage des comptes (I-03) : la fonction la plus dangereuse

Supprimer des comptes en masse est **irréversible** (`userdel -r` efface aussi le home). Garde-fous :

| Garde-fou | Comment |
|---|---|
| Vérifier l'appartenance **exacte** aux groupes | Parcourir `id -nG "$user"` mot par mot et comparer avec `==`. Une regex mal construite (accolades en trop, `\b` qui matche `sudo-users`…) peut ne **jamais** matcher → tous les comptes supprimés, admins compris |
| Ne jamais supprimer l'admin courant | Exclure `${SUDO_USER:-}` et les comptes de `ALLOWED_SSH_USERS` |
| Mode simulation | Une option `DRY_RUN=yes` qui liste sans supprimer |
| Préférer verrouiller | `usermod -L -e 1 user` : réversible, garde les preuves (forensic) |
| Logger chaque compte | Pour le rapport : « 3 unauthorized users removed: guest, temp, test » |

> **Le scénario du lock-out total** : root verrouillé (I-04) + mots de passe SSH désactivés (S-01) + ton compte admin supprimé par erreur (I-03) = plus personne ne peut se connecter. Seul un accès console permet de récupérer la machine. L'ordre d'exécution et les exclusions ne sont pas des détails.

### Verrouiller root (I-04)

`passwd -l root` ajoute `!` devant le hash : plus de connexion root **par mot de passe** (console, `su`). L'administration se fait via `sudo` depuis un compte nominatif, ce qui laisse une trace de **qui** a fait quoi. Idempotent : relancer ne change rien.

---

## 8. Domaine système

### apt en mode non interactif (H-01)

```bash
export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get -y -q -o Dpkg::Options::="--force-confdef" -o Dpkg::Options::="--force-confold" upgrade
```

| Option | Rôle |
|---|---|
| `DEBIAN_FRONTEND=noninteractive` | Aucune question posée pendant l'installation |
| `--force-confdef --force-confold` | Si un fichier de config a été modifié localement, garder **notre** version sans demander |
| `apt-get` plutôt que `apt` | `apt` est fait pour les humains (interface instable en script) |

> Mettre à jour, c'est corriger les vulnérabilités connues (CVE). Un serveur non patché est le vecteur d'entrée le plus fréquent (projet Lifecycle Defense en M5). En production : `unattended-upgrades` pour les correctifs de sécurité automatiques.

### Retirer les outils dangereux (H-02)

| Paquet | Pourquoi |
|---|---|
| `telnet` | Protocole **en clair** : identifiants lisibles sur le réseau (tu le verras dans Wireshark en M2) |
| `ftp` | Même problème : en clair |
| `netcat-traditional` | Le « couteau suisse » de l'attaquant : reverse shells, transferts de fichiers. Inutile sur un serveur de prod, précieux pour qui le compromet |

`apt-get purge` supprime aussi les fichiers de config (contrairement à `remove`). Sur un paquet absent, apt affiche un message et renvoie 0 : c'est idempotent, mais le rapport peut le signaler en `[WARN]` (« already absent »).

### Outils de sécurité (H-03)

| Outil | Rôle |
|---|---|
| `auditd` | Journalise au niveau noyau les événements sensibles : accès à `/etc/shadow`, appels système, commandes lancées. C'est la boîte noire pour l'investigation |
| `fail2ban` | Lit les logs (SSH…) et **bannit au pare-feu** les IP qui accumulent les échecs : anti brute force réseau |

Installer ne suffit pas : vérifier qu'ils tournent (`systemctl is-active auditd fail2ban`) et les activer au boot (`systemctl enable --now`).

---

## 9. Rapport d'audit : prouver, pas affirmer

> Un outil de sécurité qui travaille en silence est dangereux. L'auditeur veut une **preuve**, pas une promesse.

La différence essentielle :

| Rapport déclaratif | Rapport vérifié |
|---|---|
| « J'ai lancé `passwd -l root` » | « `passwd -S root` renvoie `L` : root est verrouillé » |
| Écrit **pendant** l'action | Écrit **après** une vérification de l'état réel |
| Dit « Success » même si la commande a échoué | Détecte les échecs et les fausses réussites |

```bash
check() {   # check "description" commande...
    local desc="$1"; shift
    if "$@" &>/dev/null; then report INFO "$desc"; else report ERROR "$desc"; FAILED=1; fi
}

check "Root password locked"        bash -c 'passwd -S root | grep -q " L "'
check "SSH root login disabled"     bash -c 'sshd -T | grep -qx "permitrootlogin no"'
check "IP forwarding disabled"      bash -c 'grep -qx "net.ipv4.ip_forward=0" /etc/sysctl.conf'
check "auditd running"              systemctl is-active --quiet auditd
```

Contenu attendu : date, chaque contrôle avec son niveau, des **comptes** (« 3 unauthorized users removed: … », « Installed: auditd, fail2ban »), puis un statut global `PASS` / `FAIL` (FAIL dès qu'un `[ERROR]` apparaît).

> Penser aussi à l'idempotence du rapport : s'il est construit dans un fichier temporaire, le **vider au démarrage**, sinon un run interrompu laisse des lignes qui se retrouvent dans le rapport suivant.

---

## 10. Cheatsheet de vérification

| Contrôle | Commande |
|---|---|
| Config SSH effective | `sshd -T \| grep -iE 'port\|permitrootlogin\|passwordauth\|pubkeyauth\|allowusers'` |
| Paramètres noyau actifs | `sysctl net.ipv4.ip_forward net.ipv4.icmp_echo_ignore_all` |
| Politique de mot de passe | `grep -E 'minlen\|minclass' /etc/security/pwquality.conf` |
| Expiration d'un compte | `chage -l alice` |
| Compteur d'échecs | `faillock --user alice` |
| Tester PAM | `pamtester login alice authenticate` |
| Statut du mot de passe root | `passwd -S root` |
| Comptes humains | `awk -F: '$3>=1000 && $3<65534 {print $1}' /etc/passwd` |
| Groupes exacts | `id -nG alice` |
| Paquet installé ? | `dpkg -s telnet &>/dev/null && echo installé` |
| Services de sécurité | `systemctl is-active auditd fail2ban` |
| Pare-feu (hors lab) | `ufw status verbose` |
| Analyse de durcissement complète | `lynis audit system` (outil d'audit open source) |

---

## 11. Pièges et erreurs fréquentes

- **Faute de frappe dans un nom de variable** (`FAIL_LOCK_ATTEMPS` vs `FAIL_LOCK_ATTEMPTS`, `FIREWALLRULES_DIRECTORY` vs `HARDENING_DIRECTORY`) : sans `set -u`, Bash remplace par une chaîne vide, sans erreur.
- **`source ./lib/...`** en chemin relatif : le script ne marche que lancé depuis son dossier.
- `sed 's/…/…/' || echo >> …` : `sed` réussit même sans remplacement, l'ajout ne se fait jamais.
- Faute dans un motif `sed` (`inet.ipv4`) : la ligne n'est jamais modifiée, en silence.
- **Ordre des lignes `pam_faillock`** inversé : un mauvais mot de passe devient accepté.
- Regex de groupes mal formée → le nettoyage supprime **tous** les comptes, admins compris.
- `login.defs` modifié sans `chage` : les comptes existants gardent leur ancienne expiration.
- Variable de config définie mais jamais utilisée (`SSH_PORT` non appliqué dans `sshd_config`, `ALLOW_HTTP` ignoré) : la politique n'est pas réellement appliquée.
- `sshd_config.d/` ignoré : la config effective n'est pas celle qu'on croit.
- Paramètres sysctl écrits mais pas rechargés (`sysctl -p`).
- Logger « Success » avant (ou sans) vérifier le résultat.
- Une étape de la politique commentée (ex. `apt-get upgrade`) : H-01 non conforme, mais le rapport dit PASS.
- `sudo` dans un script qui tourne déjà en root : inutile.
- Fichier temporaire de rapport non nettoyé au démarrage.

---

## 12. Auto-test (café)

<details><summary><b>Q1.</b> Quelle est la chaîne qui va d'une politique de sécurité à une preuve de conformité ?</summary>

Politique (langage courant) → standard (STIG, CIS) → contrôle technique (réglage précis) → implémentation (code) → preuve (rapport qui vérifie l'état réel).
</details>

<details><summary><b>Q2.</b> Différence entre AuthN et AuthZ ?</summary>

AuthN (authentification) : vérifier **qui** tu es (mot de passe, clé, MFA). AuthZ (autorisation) : décider **ce que** tu as le droit de faire (permissions, groupes, sudoers). L'authentification précède toujours l'autorisation.
</details>

<details><summary><b>Q3.</b> Pourquoi <code>set -u</code> est-il précieux dans un script de durcissement ?</summary>

Il transforme une variable non définie (souvent une faute de frappe) en erreur immédiate. Sans lui, Bash la remplace par une chaîne vide, et une règle de sécurité peut être appliquée avec une valeur vide sans que personne ne s'en rende compte.
</details>

<details><summary><b>Q4.</b> Pourquoi <code>sed -i 's/^X=.*/X=1/' f || echo "X=1" >> f</code> n'est-il pas idempotent correctement ?</summary>

`sed` renvoie 0 même s'il n'a rien remplacé : l'`echo` ne s'exécute jamais, donc une ligne absente n'est jamais ajoutée. Il faut tester la présence avec `grep -q` d'abord : remplacer si présent, sinon ajouter.
</details>

<details><summary><b>Q5.</b> Quelle différence entre <code>sysctl -w</code> et une ligne dans <code>/etc/sysctl.conf</code> ?</summary>

`sysctl -w` applique immédiatement mais est perdu au redémarrage. Le fichier est persistant mais ne s'applique qu'au boot ou après `sysctl -p`. Pour être conforme tout de suite et durablement : les deux (fichier + `sysctl -p`).
</details>

<details><summary><b>Q6.</b> Dans quel ordre durcir SSH pour ne pas se verrouiller dehors ?</summary>

Vérifier qu'un admin autorisé se connecte par clé, ouvrir le nouveau port au pare-feu, modifier la config, valider avec `sshd -t`, recharger, puis tester une nouvelle connexion avant de fermer l'ancienne session.
</details>

<details><summary><b>Q7.</b> Dans la pile <code>pam_faillock</code>, que se passe-t-il si les lignes <code>authfail</code> et <code>authsucc</code> sont inversées ?</summary>

`pam_unix` a `success=1` (saute une ligne en cas de succès). Inversées, un bon mot de passe saute sur `authfail` (refus) et un mauvais tombe sur `authsucc`, `sufficient` → accès accordé. Le contrôle devient une porte ouverte.
</details>

<details><summary><b>Q8.</b> <code>PASS_MAX_DAYS 90</code> est dans <code>/etc/login.defs</code>. Alice, créée l'an dernier, est-elle concernée ?</summary>

Non : `login.defs` ne s'applique qu'aux comptes créés ensuite. Il faut `chage -M 90 alice` pour les comptes existants.
</details>

<details><summary><b>Q9.</b> Pourquoi préférer verrouiller un compte plutôt que le supprimer ?</summary>

Le verrouillage est réversible (erreur possible dans la liste) et conserve les fichiers de l'utilisateur, utiles en cas d'enquête. `userdel -r` est définitif.
</details>

<details><summary><b>Q10.</b> Pourquoi retirer <code>telnet</code>, <code>ftp</code> et <code>netcat</code> d'un bastion ?</summary>

telnet et ftp transmettent les identifiants en clair. netcat sert aux attaquants à ouvrir des reverse shells et à transférer des fichiers. Aucun n'est utile sur un serveur durci.
</details>

<details><summary><b>Q11.</b> Rôles respectifs d'auditd et de fail2ban ?</summary>

auditd journalise finement les événements système (accès aux fichiers sensibles, commandes) pour l'investigation. fail2ban surveille les logs et bannit au pare-feu les IP qui multiplient les échecs d'authentification.
</details>

<details><summary><b>Q12.</b> Quelle différence entre un rapport déclaratif et un rapport vérifié ?</summary>

Le déclaratif dit « j'ai lancé la commande ». Le vérifié contrôle l'état réel du système après coup (`sshd -T`, `passwd -S root`, `systemctl is-active`) : il détecte les échecs silencieux et constitue une vraie preuve de conformité.
</details>
