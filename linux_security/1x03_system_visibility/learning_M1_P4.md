# M1 · P4 — System Visibility — Learning

> **Scénario :** « The Crypto-Jacking ». Le serveur web rame, le CPU est à 100 %. Un prestataire malveillant a installé un crypto-mineur qui **maquille son nom**, **écoute des ordres sur un port élevé** et **renaît quand on le tue**. Il faut le trouver, relier le processus à son port, le neutraliser avec les bons signaux et comprendre par les logs comment il a démarré, sans détruire les preuves.

> **TL;DR**
> 1. Les fichiers montrent ce qui est **stocké** ; les processus montrent ce qui **tourne maintenant**. Un malware actif est un processus : il consomme du CPU, tient des sockets, écrit sur le disque.
> 2. Trois couches à interroger : **processus** (`ps`, `/proc`), **réseau** (`ss`, `lsof`), **logs** (`journalctl`, `/var/log`, `dmesg`).
> 3. En réponse à incident : **observer → geler (SIGSTOP) → collecter les preuves → tuer (TERM puis KILL) → trouver la persistance**, sinon il revient.

---

## 1. Les processus

### Naissance d'un processus : fork + exec

```mermaid
flowchart LR
    S["bash (PID 1200)"] -- "fork()" --> C["copie de bash (PID 1305)<br/>PPID = 1200"]
    C -- "exec('./miner')" --> M["miner (PID 1305)<br/>même PID, nouveau programme"]
    M -- "exit()" --> Z["zombie, en attente<br/>que le parent lise son code"]
    Z -- "wait() du parent" --> X["disparu"]
```

| Notion | Sens |
|---|---|
| **PID** | Identifiant unique du processus |
| **PPID** | PID du **parent**, celui qui l'a lancé |
| **PID 1** | `systemd` (ou `init`) : l'ancêtre de tout, il adopte les orphelins |
| **UID / user** | Le compte qui exécute le processus, donc ses droits |

> **Pourquoi le PPID est crucial en forensic ?** Il raconte **qui a lancé quoi**. Un shell dont le parent est `apache2` ou `php-fpm` = exploitation web. Un parent `cron` = tâche planifiée (persistance). Un parent `sshd` = quelqu'un s'est connecté. On remonte l'arbre jusqu'à l'origine.

### Les états d'un processus

| Code | État | Sens |
|---|---|---|
| `R` | Running | En cours d'exécution ou prêt |
| `S` | Sleeping | Attend un événement (la majorité des processus) |
| `D` | Uninterruptible sleep | Attend une I/O disque : **même SIGKILL n'agit qu'à la fin de l'attente** |
| `T` | Stopped | Gelé (SIGSTOP) |
| `Z` | **Zombie** | Terminé, mais le parent n'a pas récupéré son code de retour |
| `I` | Idle | Thread noyau inactif |

### Les zombies et les orphelins

- **Zombie** : déjà mort, il n'utilise ni CPU ni mémoire, juste une entrée dans la table des processus. On **ne peut pas tuer un zombie** (il est déjà mort) : il faut que le parent fasse son `wait()`, ou tuer le **parent** pour que `systemd` adopte le zombie et le nettoie.
- Beaucoup de zombies = un parent bogué… ou un malware qui forke en boucle.
- **Orphelin** : processus dont le parent est mort, adopté par PID 1. Un processus suspect **détaché**, avec un PPID de 1 et sans terminal (`TTY` = `?`), est un classique des backdoors (`nohup`, double fork).

---

## 2. `/proc` : la vérité du noyau

`/proc` n'est pas un vrai dossier sur le disque : c'est une **fenêtre sur la mémoire du noyau**. `ps` et `top` ne font que lire `/proc`. Si un attaquant remplace le binaire `ps` pour se cacher, `/proc` dit toujours la vérité (sauf rootkit noyau).

| Chemin | Contenu | Intérêt forensic |
|---|---|---|
| `/proc/PID/cmdline` | Ligne de commande (séparée par `\0`) | Arguments réels (pool de minage, wallet…) |
| `/proc/PID/environ` | Variables d'environnement (séparées par `\0`) | Secrets, chemins, `LD_PRELOAD` suspect |
| `/proc/PID/exe` | Lien vers le **vrai binaire** | Démasque un nom maquillé. `(deleted)` = binaire supprimé du disque après lancement, gros signal d'alerte |
| `/proc/PID/cwd` | Dossier de travail courant | Souvent `/tmp` ou `/dev/shm` pour un malware |
| `/proc/PID/fd/` | Descripteurs ouverts (fichiers, sockets) | Ce que le processus lit/écrit |
| `/proc/PID/status` | État, PPID, UID, mémoire… | Version lisible |
| `/proc/PID/maps` | Zones mémoire et bibliothèques chargées | Bibliothèque injectée ? |

```bash
tr '\0' '\n' < /proc/1234/environ     # rendre lisible (tâche 1)
tr '\0' ' '  < /proc/1234/cmdline; echo
ls -l /proc/1234/exe                  # vrai binaire
cp /proc/1234/exe /tmp/preuve.bin     # récupérer un binaire même s'il a été supprimé du disque !
```

> **Nom maquillé** : le nom court d'un processus (`comm`, limité à 15 caractères) est modifiable par le programme lui-même. Un mineur peut s'appeler `kworker` ou `[kthreadd]` pour se fondre parmi les threads noyau. Les vrais threads noyau ont pour parent le PID 2 et **pas de `exe`** : un « kworker » avec un `/proc/PID/exe` qui pointe vers `/tmp/.x` est un imposteur.

---

## 3. `ps` et `top`

| Commande | Usage |
|---|---|
| `ps aux` | Tous les processus, format BSD |
| `ps -ef` | Tous les processus avec PPID, format standard |
| `ps -eo pid,ppid,user,stat,pcpu,pmem,comm --sort=-pcpu` | Colonnes choisies, triées par CPU décroissant |
| `ps -o ppid= -p PID` | Une seule valeur, sans en-tête (le `=` vide le titre) |
| `ps -o user= -p PID` | Propriétaire |
| `ps -eo pid,stat \| awk '$2 ~ /^Z/'` | Zombies |
| `ps -ef --forest` / `pstree -p` | Arbre des processus |
| `top -b -n1` | Instantané de `top`, utilisable dans un script |

> **`%CPU` de `ps` ≠ `%CPU` de `top`** : `ps` affiche la **moyenne depuis le lancement** du processus (temps CPU / temps écoulé). `top` affiche l'usage **instantané**. Un processus qui vient de s'emballer peut paraître calme dans `ps`.

---

## 4. Les signaux

Un signal est une **notification envoyée par le noyau** à un processus. Le processus peut l'**intercepter** (handler), l'**ignorer** ou laisser l'action par défaut… sauf pour deux signaux.

| Signal | N° | Action par défaut | Interceptable ? | Usage |
|---|---|---|---|---|
| `SIGHUP` | 1 | Terminer | Oui | Souvent « recharge ta config » pour les démons |
| `SIGINT` | 2 | Terminer | Oui | Ctrl+C |
| `SIGKILL` | 9 | Tuer | **Non** | Force brute, géré par le noyau |
| `SIGTERM` | 15 | Terminer | Oui | Demande polie (défaut de `kill`) |
| `SIGCONT` | 18 | Reprendre | Oui | Relance un processus gelé |
| `SIGSTOP` | 19 | Geler | **Non** | Pause totale, état conservé |
| `SIGTSTP` | 20 | Geler | Oui | Ctrl+Z |

```bash
kill PID              # = kill -15 = kill -TERM = kill -SIGTERM
kill -9 PID           # SIGKILL
kill -STOP PID        # geler ; kill -CONT PID pour reprendre
kill -l               # liste des signaux
```

### Pourquoi demander poliment d'abord ?

- **SIGTERM** laisse le programme **finir proprement** : vider ses buffers, fermer ses connexions, supprimer ses fichiers temporaires. Un SIGKILL direct sur une base de données peut corrompre des données.
- Un malware peut **intercepter SIGTERM** (en bash : `trap '' TERM`) et continuer à tourner. D'où l'escalade vers **SIGKILL**, que le processus ne voit même pas.

### Pourquoi geler avant de tuer ?

`SIGSTOP` fige le processus **avec tout son état** : mémoire, sockets ouvertes, fichiers. On peut alors, sans qu'il agisse ni s'auto-détruise :
- copier son binaire (`/proc/PID/exe`), lire sa ligne de commande et son environnement ;
- lister ses connexions (`ss -tnp`, `lsof -p PID`) ;
- faire un dump mémoire (vu en M13, forensic avec Volatility).

> Règle forensic : **ne pas détruire les preuves prématurément**. Tuer d'abord, c'est perdre la mémoire et les connexions actives.

### « Il renaît quand je le tue »

Si le processus revient, c'est qu'**autre chose le relance**. Tuer l'enfant ne sert à rien tant que le relanceur existe :

| Mécanisme de respawn | Où chercher |
|---|---|
| Processus parent « gardien » | PPID → tuer (ou geler) le **parent** d'abord |
| Tâche cron | `crontab -l -u user`, `/etc/cron*`, `/var/spool/cron/` |
| Service systemd avec `Restart=always` | `systemctl list-units --type=service`, `/etc/systemd/system/` |
| Script de démarrage du shell | `~/.bashrc`, `~/.profile`, `/etc/profile.d/` |

---

## 5. Le réseau : quelles portes sont ouvertes ?

### États des sockets TCP

| État | Sens | Signal d'alerte |
|---|---|---|
| `LISTEN` | Attend des connexions | Port inconnu en écoute = backdoor potentielle |
| `ESTABLISHED` | Connexion active | Connexion sortante vers une IP inconnue (pool de minage, serveur C2) |
| `SYN_SENT` | Tentative de connexion sortante | Un processus qui cherche à joindre l'extérieur |
| `SYN_RECV` | Demande entrante en cours | Beaucoup = possible SYN flood |
| `TIME_WAIT` | Connexion fermée, attente de sécurité | Normal, même en grand nombre sur un serveur web |
| `CLOSE_WAIT` | L'autre côté a fermé, l'application locale pas encore | Beaucoup = application qui fuit ses connexions |

### `0.0.0.0` vs `127.0.0.1`

| Adresse d'écoute | Accessible depuis |
|---|---|
| `0.0.0.0:3306` / `[::]:3306` | **Toutes** les interfaces : le réseau entier |
| `127.0.0.1:3306` | Uniquement la machine elle-même |

Une base de données en `0.0.0.0` sans firewall est exposée au monde entier. C'est la première chose à vérifier dans une liste de ports.

### `ss` (le remplaçant moderne de `netstat`)

| Option | Sens |
|---|---|
| `-t` / `-u` | TCP / UDP |
| `-l` | Seulement les sockets en écoute |
| `-n` | Numérique : pas de résolution de noms ni de ports (plus rapide, plus fiable) |
| `-p` | Affiche le **processus** propriétaire (root nécessaire pour voir ceux des autres) |
| `-4` / `-6` | IPv4 / IPv6 |
| `-H` | Sans ligne d'en-tête |

```bash
ss -tulpn                          # LE réflexe : tout ce qui écoute, avec le processus
ss -tnp state established          # connexions actives
ss -H -lnt4 | awk '{print $4}' | awk -F: '{print $NF}' | sort -nu   # ports TCP IPv4 (tâche 7)
```

### `lsof` : « list open files »

Sous Linux, **une socket est un fichier**. `lsof` voit donc fichiers **et** connexions.

```bash
lsof -iTCP:8080 -sTCP:LISTEN -nP   # qui écoute sur 8080 (tâche 8)
lsof -p 1234                       # tout ce que le processus 1234 a ouvert
lsof -i @203.0.113.5               # qui parle à cette IP
lsof +L1                           # fichiers supprimés mais encore ouverts (malware effacé du disque)
```

---

## 6. Les logs

### Où sont-ils ?

| Source | Contenu | Accès |
|---|---|---|
| `journalctl` | Journal structuré de systemd (tous les services) | Groupe `systemd-journal` ou root pour tout voir |
| `/var/log/auth.log` (Debian/Ubuntu) · `/var/log/secure` (RHEL) | Authentifications : SSH, sudo, su | Groupe `adm` |
| `/var/log/syslog` · `/var/log/messages` | Messages système généraux | |
| `/var/log/kern.log` | Messages du noyau, persistés | |
| `dmesg` | **Ring buffer** du noyau (en mémoire, écrasé quand il est plein) | Souvent restreint aux admins (`kernel.dmesg_restrict = 1`) |

### `journalctl`

| Commande | Sens |
|---|---|
| `journalctl -u ssh` | Logs d'un service |
| `journalctl --since "30 min ago"` | Filtre temporel (`--until` aussi) |
| `journalctl -p err` | Priorité erreur et plus grave |
| `journalctl -k` | Messages du noyau (équivalent dmesg) |
| `journalctl -b` | Depuis le dernier démarrage |
| `journalctl _PID=1234` / `_UID=33` | Par processus / par utilisateur |
| `journalctl -f` | Suivre en direct |

### Filtrer par date dans un fichier texte (tâche 10)

Sans journald, il faut comparer des dates écrites en texte. Le format change tout :

| Format | Exemple | Comparaison de chaînes fiable ? |
|---|---|---|
| Syslog classique | `Nov 30 15:20:01` | **Non** : alphabétiquement, `Dec` < `Nov`, et l'année est absente |
| ISO 8601 / RFC 3339 (distributions récentes, ex. Ubuntu 24.04) | `2026-11-30T15:20:01.123+01:00` | **Oui** : l'ordre alphabétique est l'ordre chronologique |

> Moralité : avant de filtrer un log par date, **regarde son format** (`head -3`). Les formats ISO ont été conçus exactement pour être triables comme du texte.

### Le kernel ring buffer (tâche 11)

`segfault` = un programme a accédé à une zone mémoire interdite et le noyau l'a tué. En sécurité, des segfaults en série sur un même service peuvent trahir une **tentative d'exploitation** (buffer overflow en cours de mise au point : tu le verras en M18).

---

## 7. Le workflow de réponse à incident

```mermaid
flowchart TD
    A["1. Qui consomme ?<br/>ps --sort=-pcpu / top -bn1"] --> B["2. C'est quoi vraiment ?<br/>/proc/PID/exe, cmdline, environ, cwd"]
    B --> C["3. D'où ça vient ?<br/>PPID, user, pstree"]
    C --> D["4. Ça parle à qui ?<br/>ss -tulpn, lsof -p PID"]
    D --> E["5. Geler<br/>kill -STOP PID"]
    E --> F["6. Collecter les preuves<br/>copie de exe, sorties, dump mémoire"]
    F --> G["7. Neutraliser<br/>kill -TERM, puis -KILL"]
    G --> H["8. Persistance ?<br/>cron, systemd, .bashrc, parent gardien"]
    H --> I["9. Comment c'est arrivé ?<br/>journalctl, auth.log, kern.log"]
```

---

## 8. Cheatsheet

| Question | Commande |
|---|---|
| Top CPU instantané | `top -b -n1 \| head -15` |
| Top CPU (moyenne) | `ps -eo pid,comm,pcpu --sort=-pcpu \| head` |
| Vrai binaire d'un PID | `ls -l /proc/PID/exe` |
| Environnement d'un PID | `tr '\0' '\n' < /proc/PID/environ` |
| Parent d'un PID | `ps -o ppid= -p PID` |
| Propriétaire d'un PID | `ps -o user= -p PID` |
| Arbre | `ps -ef --forest` |
| Zombies | `ps -eo pid,stat \| awk '$2 ~ /^Z/ {print $1}'` |
| Ports en écoute + processus | `sudo ss -tulpn` |
| Qui écoute sur un port | `sudo lsof -iTCP:PORT -sTCP:LISTEN -nP` |
| Fichiers ouverts d'un PID | `sudo lsof -p PID` |
| Binaires supprimés encore actifs | `sudo ls -l /proc/*/exe 2>/dev/null \| grep deleted` |
| Logs SSH récents | `journalctl -u ssh --since "30 min ago"` |
| Erreurs noyau | `journalctl -k -p err` / `grep segfault /var/log/kern.log` |

---

## 9. Pièges et erreurs fréquentes

- Croire le **nom** d'un processus : il se maquille. Vérifier `/proc/PID/exe`.
- Prendre `%CPU` de `ps` pour une mesure instantanée : c'est une moyenne sur toute la vie du processus.
- Dans `ps aux` (ou `ps -o user` avec en-tête), un nom d'utilisateur long est **tronqué** (`verylon+`), et certaines versions affichent l'UID à la place. Pour un audit, élargir la colonne : `ps -o user:32= -p PID`.
- `lsof` tronque les noms de commande à 9 caractères par défaut : `lsof +c 0` pour le nom complet.
- Oublier `sudo` avec `ss -p` ou `lsof` : sans root, on ne voit pas les processus des autres utilisateurs, et la sortie paraît vide.
- Un même port en écoute sur plusieurs adresses apparaît plusieurs fois : `sort -nu` pour dédoublonner.
- `kill -9` en premier réflexe : pas de nettoyage pour les services légitimes, et preuves perdues pour les malwares.
- Tuer l'enfant sans chercher le **relanceur** : il revient.
- Vouloir tuer un **zombie** : impossible, il faut agir sur son parent.
- Comparer des dates syslog (`Nov 30`) comme des chaînes : faux au changement de mois et d'année.

---

## 10. Auto-test (café)

<details><summary><b>Q1.</b> Que signifient PID et PPID, et pourquoi le PPID intéresse-t-il un analyste ?</summary>

PID : identifiant du processus. PPID : identifiant de son parent. Le PPID révèle l'origine : un shell lancé par `apache2` indique une exploitation web, un processus lancé par `cron` une tâche planifiée.
</details>

<details><summary><b>Q2.</b> Peut-on tuer un zombie avec <code>kill -9</code> ?</summary>

Non : il est déjà mort. Il attend que son parent lise son code de retour. Il faut que le parent fasse `wait()`, ou tuer le parent pour que PID 1 adopte le zombie et le nettoie.
</details>

<details><summary><b>Q3.</b> Pourquoi <code>/proc</code> est-il plus fiable que <code>ps</code> ?</summary>

`ps` est un programme qui lit `/proc`. Un attaquant peut remplacer le binaire `ps`, mais `/proc` est fourni directement par le noyau (seul un rootkit noyau peut le falsifier).
</details>

<details><summary><b>Q4.</b> Pourquoi faut-il <code>tr '\0' '\n'</code> pour lire <code>/proc/PID/environ</code> ?</summary>

Les variables y sont séparées par des octets nuls, pas par des retours à la ligne. `tr` remplace chaque `\0` par `\n` pour obtenir une variable par ligne.
</details>

<details><summary><b>Q5.</b> Différence entre SIGTERM et SIGKILL ?</summary>

SIGTERM (15) demande au processus de s'arrêter : il peut l'intercepter, nettoyer, ou l'ignorer. SIGKILL (9) est appliqué directement par le noyau : le processus ne peut ni l'intercepter ni l'ignorer, et n'a aucune chance de nettoyer.
</details>

<details><summary><b>Q6.</b> Pourquoi geler un processus suspect avec SIGSTOP avant de le tuer ?</summary>

Pour conserver les preuves : sa mémoire, ses connexions, ses fichiers ouverts et son binaire restent disponibles pour l'analyse, sans qu'il puisse agir ou s'effacer.
</details>

<details><summary><b>Q7.</b> Un processus revient après chaque <code>kill -9</code>. Que cherches-tu ?</summary>

Le mécanisme qui le relance : un parent gardien (PPID), une tâche cron, un service systemd avec `Restart=always`, un script de démarrage (`.bashrc`, `/etc/profile.d/`).
</details>

<details><summary><b>Q8.</b> Un processus <code>kworker</code> a un <code>/proc/PID/exe</code> qui pointe vers <code>/tmp/.x (deleted)</code>. Conclusion ?</summary>

C'est un imposteur : un vrai thread noyau n'a pas de binaire. Le binaire a en plus été supprimé du disque après le lancement, une technique d'effacement de traces. On peut encore le récupérer avec `cp /proc/PID/exe`.
</details>

<details><summary><b>Q9.</b> Quelle différence entre un service qui écoute sur <code>0.0.0.0:3306</code> et sur <code>127.0.0.1:3306</code> ?</summary>

`0.0.0.0` : joignable depuis toutes les interfaces, donc le réseau. `127.0.0.1` : joignable uniquement depuis la machine elle-même.
</details>

<details><summary><b>Q10.</b> Que signifient LISTEN, ESTABLISHED et TIME_WAIT ?</summary>

LISTEN : socket en attente de connexions. ESTABLISHED : connexion active. TIME_WAIT : connexion fermée, gardée un court moment pour absorber les derniers paquets (normal).
</details>

<details><summary><b>Q11.</b> Quelle commande unique donne tous les ports en écoute avec le processus associé ?</summary>

`sudo ss -tulpn` (TCP + UDP, en écoute, avec processus, numérique).
</details>

<details><summary><b>Q12.</b> Pourquoi le filtrage par comparaison de chaînes marche-t-il sur <code>2026-11-30T15:20:01</code> mais pas sur <code>Nov 30 15:20:01</code> ?</summary>

Le format ISO va du plus grand au plus petit (année, mois, jour, heure) avec des chiffres de largeur fixe : l'ordre alphabétique est l'ordre chronologique. Le format syslog commence par un nom de mois (`Dec` < `Nov` alphabétiquement) et n'a pas d'année.
</details>
