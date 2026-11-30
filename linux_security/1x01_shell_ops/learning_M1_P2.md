# M1 · P2 — The Shell Operations : IO, Redirections & Filters — Learning

> **Scénario :** « The Forensic Needle ». Après une intrusion, le SIEM a été désactivé par l'attaquant. Il reste des logs bruts (2 Go d'access.log, auth.log, 12 000 fichiers de config). On extrait les indicateurs de compromission **uniquement avec le shell**.

> **TL;DR**
> 1. Tout processus a 3 flux : **stdin (0)**, **stdout (1)**, **stderr (2)**. Les rediriger, c'est choisir où ils vont.
> 2. Le **pipe** chaîne des petits outils (`grep` filtre, `sed` transforme, `awk` découpe en colonnes, `sort | uniq -c` compte) sans fichier temporaire.
> 3. On passe de l'**opérateur** (qui tape des commandes) à l'**analyste** (qui extrait du sens de millions de lignes) : boucles, conditions, codes retour, traitement en masse avec `xargs`.

---

## 1. Les flux standards et les descripteurs de fichiers

Sous Linux, **tout est fichier**, y compris les entrées/sorties. Chaque processus reçoit trois descripteurs ouverts :

```mermaid
flowchart LR
    IN["stdin (fd 0)<br/>clavier par défaut"] --> P((processus))
    P --> OUT["stdout (fd 1)<br/>écran par défaut"]
    P --> ERR["stderr (fd 2)<br/>écran par défaut"]
```

| fd | Nom | Usage |
|---|---|---|
| 0 | stdin | Ce que le programme lit |
| 1 | stdout | Le résultat « normal » |
| 2 | stderr | Les erreurs et diagnostics |

> Pourquoi séparer stdout et stderr ? Pour pouvoir **piper le résultat** sans polluer la suite avec des messages d'erreur, et inversement **logger les erreurs** à part.

On peut les voir en vrai : `ls -l /proc/$$/fd` liste les descripteurs du shell courant (`$$` = son PID).

---

## 2. Redirections

| Syntaxe | Effet |
|---|---|
| `cmd > f` | stdout → f (écrase) |
| `cmd >> f` | stdout → f (ajoute) |
| `cmd 2> f` | stderr → f |
| `cmd 2>/dev/null` | Jeter stderr |
| `cmd > f 2>&1` | stdout **et** stderr → f |
| `cmd &> f` | Raccourci bash de la ligne précédente |
| `cmd < f` | f → stdin |
| `echo msg >&2` | Écrire **sur stderr** (utile pour les messages d'erreur d'un script) |
| `cmd <<< "texte"` | Here-string : une chaîne → stdin |

### L'ordre compte : `2>&1` est une copie, pas un lien

```bash
cmd > f 2>&1   # OK : stdout → f, PUIS stderr → là où va stdout (f)
cmd 2>&1 > f   # KO : stderr → l'écran (où allait stdout à ce moment), PUIS stdout → f
```

Lis `2>&1` comme « fd 2 devient une **copie** de fd 1 **tel qu'il est maintenant** ». Les redirections s'appliquent de gauche à droite.

### Rediriger tout un script d'un coup : `exec` (tâche 0)

```bash
exec > "$1" 2>&1   # à partir d'ici, TOUT stdout et stderr du script part dans le fichier
echo "Starting Task"
echo "Error: Work Failed" >&2
```

`exec` sans commande ne lance rien : il **modifie les descripteurs du shell courant**. Toutes les commandes suivantes en héritent. Variante utile en prod : `exec > >(tee -a run.log) 2>&1` pour logger **et** afficher.

---

## 3. Le modèle du pipeline

```mermaid
flowchart LR
    A["cat access.log"] -- stdout → stdin --> B["grep ' 404 '"]
    B --> C["awk '{print $1}'"]
    C --> D["sort"]
    D --> E["uniq -c"]
    E --> F["sort -nr | head"]
```

- Les commandes d'un pipe tournent **en parallèle**, reliées par un tampon en mémoire.
- Pas de fichier temporaire : rien à nettoyer, rien qui traîne sur le disque (important en forensic, où l'on évite d'écrire sur la machine analysée).
- Ça marche en **flux** : on peut traiter un log de 2 Go sans le charger en RAM.
- Un pipe ne transporte que **stdout**. stderr passe à côté (sauf `|&` ou `2>&1 |`).

### Process substitution : `<( )` et `>( )` (tâche 1)

Quand une commande attend des **fichiers** (comme `diff` ou `comm`) mais qu'on a des **sorties de commandes** :

```bash
diff <(cut -d: -f1 /etc/passwd) <(cut -d: -f1 /etc/passwd | sort)
```

`<(cmd)` est remplacé par un chemin du type `/dev/fd/63`, un pseudo-fichier dont la lecture renvoie la sortie de `cmd`. Fais `echo <(true)` pour le voir.

| Outil | Pour quoi |
|---|---|
| `diff <(a) <(b)` | Comparer deux sorties (config avant/après, deux serveurs) |
| `comm -13 <(sort a) <(sort b)` | Lignes présentes seulement dans b (nouveaux comptes, nouveaux ports…) |
| `cmd > >(tee log)` | `>( )` : écrire vers une commande comme si c'était un fichier |

Lire la sortie de `diff` : `1,3d0` = les lignes 1 à 3 du premier fichier sont à **supprimer** (d) pour obtenir le second ; `c` = changer, `a` = ajouter. `<` = ligne du 1er fichier, `>` = ligne du 2e.

---

## 4. La boîte à outils des filtres

### grep : filtrer des lignes

| Option | Sens |
|---|---|
| `-E` | Regex étendues (`+`, `?`, `{n}`, `\|` sans backslash) |
| `-o` | N'affiche **que la partie qui matche** (idéal pour extraire des IoC) |
| `-c` | Compte les lignes qui matchent |
| `-v` | Inverse |
| `-i` | Insensible à la casse |
| `-F` | Chaîne fixe, pas de regex (plus rapide, pas de surprise avec `.`) |
| `-A 3` / `-B 3` / `-C 3` | Contexte après / avant / autour |

### sed : transformer un flux

```bash
sed 's/ancien/nouveau/'      # 1re occurrence par ligne
sed 's/ancien/nouveau/g'     # toutes les occurrences
sed -E 's/(a)(b)/\2\1/'      # groupes de capture
sed -n '10,20p'              # n'afficher que les lignes 10 à 20
sed '/^#/d'                  # supprimer les commentaires
sed -i.bak 's/x/y/' f        # modifier le fichier SUR PLACE (avec sauvegarde .bak)
```

> Sans `-i`, sed ne touche **jamais** au fichier : il écrit le résultat sur stdout. C'est ce qu'exige la tâche 3 (anonymiser pour partager, sans altérer l'original).

### awk : travailler en colonnes

Awk découpe chaque ligne en champs `$1`, `$2`… (séparateur : espaces par défaut, `-F:` pour changer).

```bash
awk '{print $1}'                      # 1re colonne
awk -F: '{print $1, $7}' /etc/passwd  # user et shell
awk '$5 > 1024 {print $9}'            # condition + action (tâche 4)
awk 'NR>1'                            # sauter la 1re ligne
awk '{s+=$10} END {print s}'          # somme d'une colonne
awk '{c[$1]++} END {for (ip in c) print c[ip], ip}'   # compter par clé
```

Structure : `motif { action }`. Variables utiles : `NR` (numéro de ligne), `NF` (nombre de champs), `$NF` (dernier champ).

### xargs : transformer un flux en arguments (tâche 2)

Beaucoup de commandes (`mv`, `rm`, `chmod`) ne lisent pas stdin : elles attendent des **arguments**. `xargs` fait le pont.

```bash
find . -name "*.log" -print0 | xargs -0 -I {} mv {} {}.old
```

| Option | Sens |
|---|---|
| `-0` | Éléments séparés par `\0` (à coupler avec `find -print0`) → gère espaces et retours à la ligne dans les noms |
| `-I {}` | Remplace `{}` par chaque élément, une commande par élément |
| `-n 1` | Un argument par commande |
| `-P 4` | 4 commandes en parallèle |

> Pourquoi `-print0 | xargs -0` ? Un nom de fichier peut contenir un espace, voire un `\n`. Le seul caractère interdit dans un nom de fichier, c'est `\0`. C'est donc le seul séparateur sûr.

### Les outils de soutien

| Outil | Usage type |
|---|---|
| `sort` | Trier (`-n` numérique, `-r` inverse, `-u` unique, `-t: -k3` par champ) |
| `uniq -c` | Compter les doublons **consécutifs** (donc toujours après `sort`) |
| `cut -d: -f1` | Extraire un champ selon un séparateur |
| `tr 'a-z' 'A-Z'` / `tr -d '\r'` | Remplacer / supprimer des caractères |
| `tee f` | Dupliquer le flux : écrire dans f **et** continuer le pipe |
| `wc -l` | Compter les lignes |
| `head -n` / `tail -n` / `tail -f` | Début / fin / suivre un log en direct |

---

## 5. Regex : l'exemple de l'adresse IPv4 (tâche 3)

| Regex | Matche | Problème |
|---|---|---|
| `([0-9]{1,3}\.){3}[0-9]{1,3}` | `192.168.1.50` | Matche aussi `999.999.999.999` et un morceau de `1.2.3.4.5` |
| `\b((25[0-5]\|2[0-4][0-9]\|1?[0-9]?[0-9])\.){3}(25[0-5]\|2[0-4][0-9]\|1?[0-9]?[0-9])\b` | Uniquement 0 à 255 par octet | Plus long, mais réellement « valide » |

Décomposition d'un octet valide :
- `25[0-5]` → 250 à 255
- `2[0-4][0-9]` → 200 à 249
- `1?[0-9]?[0-9]` → 0 à 199

Mémo regex ERE : `.` n'importe quel caractère · `\.` un vrai point · `[0-9]` un chiffre · `{1,3}` 1 à 3 fois · `+` 1 ou plus · `*` 0 ou plus · `?` optionnel · `^`/`$` début/fin de ligne · `( )` groupe · `|` ou · `\b` frontière de mot.

Teste toujours une regex sur regex101 avec des cas **qui ne doivent pas** matcher.

---

## 6. Scripter : boucles, conditions, codes retour

### Code retour : la base de toute logique shell

- Chaque commande renvoie un **code de sortie** : `0` = succès, autre = échec. Lisible dans `$?`.
- `if`, `while`, `until`, `&&`, `||` testent ce code, pas une valeur booléenne.
- `exit 1` dans un script = signaler l'échec à l'appelant (tâche 7 : argument invalide).

```bash
if id "$user" &>/dev/null; then ...   # id renvoie 0 si l'utilisateur existe
cmd && echo ok || echo ko             # attention : "ko" s'affiche aussi si echo ok échoue
```

### Tests courants : `[ ... ]`

| Test | Vrai si |
|---|---|
| `[ -d "$1" ]` | C'est un dossier |
| `[ -f "$f" ]` | C'est un fichier régulier |
| `[ -e "$f" ]` | Le chemin existe |
| `[ -z "$v" ]` / `[ -n "$v" ]` | Chaîne vide / non vide |
| `[ "$a" -gt 1024 ]` | Comparaison **numérique** (`-eq -ne -lt -le -gt -ge`) |
| `[ "$a" = "$b" ]` | Comparaison de **chaînes** |
| `[ ! ... ]` | Négation |

### Lire un fichier ligne par ligne (tâche 5)

```bash
while IFS= read -r user || [ -n "$user" ]; do
    ...
done < "$1"
```

- `-r` : ne pas interpréter les `\`.
- `IFS=` : garder les espaces en début/fin de ligne.
- `|| [ -n "$user" ]` : traiter aussi la **dernière ligne** si le fichier ne finit pas par un retour à la ligne (piège classique avec les fichiers fournis par les RH !).

### Attendre une condition : `until` (tâche 6)

```bash
until nc -z -w 1 "$1" 80 2>/dev/null; do   # tant que le port 80 ne répond pas
    echo "Waiting..."
    sleep 1
done
echo "Service UP!"
```

- `until` = « tant que la commande **échoue** » (l'inverse de `while`).
- `nc -z` : teste la connexion TCP sans envoyer de données (port scanning minimal !).
- Alternative sans netcat, en pur bash : `until (echo > /dev/tcp/"$1"/80) 2>/dev/null; do`. Bash expose des pseudo-fichiers `/dev/tcp/hôte/port` : écrire dedans ouvre une connexion TCP. Retiens-le, tu le reverras en pentest (reverse shells).

### Parcourir des fichiers (tâche 7)

```bash
shopt -s nullglob              # si aucun *.log, la boucle ne tourne pas (au lieu de "*.log" littéral)
for f in "$1"/*.log; do
    size=$(stat -c%s "$f")     # taille en octets
    ...
done
```

---

## 7. Gestion des comptes : verrouiller un utilisateur (tâche 5)

| Commande | Effet |
|---|---|
| `id user` | Infos UID/GID, code retour ≠ 0 si l'utilisateur n'existe pas |
| `usermod -L user` | Verrouille le mot de passe : ajoute `!` devant le hash dans `/etc/shadow` |
| `passwd -l user` | Équivalent |
| `usermod -U user` | Déverrouille |
| `usermod -e 1 user` / `chage -E 0 user` | Fait expirer le compte |
| `usermod -s /usr/sbin/nologin user` | Retire le shell de connexion |

> **Attention** : `-L` bloque l'authentification **par mot de passe** seulement. Un utilisateur avec une **clé SSH** dans `~/.ssh/authorized_keys` peut encore se connecter ! Pour vraiment couper un ex-employé : verrouiller **+** expirer le compte **+** retirer les clés **+** tuer ses sessions et ses tâches cron. Tu le reverras dans le projet Identity Management.

---

## 8. Application sécurité : les one-liners d'analyse de logs

Format d'une ligne Apache (combined) :

```
192.168.1.50 - - [12/Mar/2026:10:15:32 +0100] "GET /admin HTTP/1.1" 404 512 "-" "sqlmap/1.7"
     $1                    $4         $5       $6    $7      $8    $9  $10        $12...
```

| Question d'enquête | One-liner |
|---|---|
| Top 10 des IP | `awk '{print $1}' access.log \| sort \| uniq -c \| sort -nr \| head` |
| Codes HTTP les plus fréquents | `awk '{print $9}' access.log \| sort \| uniq -c \| sort -nr` |
| Qui génère des 404 (scan de répertoires) ? | `awk '$9==404 {print $1}' access.log \| sort \| uniq -c \| sort -nr \| head` |
| Outils d'attaque dans les User-Agents | `grep -iE 'sqlmap\|nikto\|nmap\|gobuster\|curl' access.log` |
| Tentatives d'injection SQL / traversal | `grep -E "union.*select\|\.\./\|%27" access.log` |
| Échecs SSH par IP | `grep "Failed password" auth.log \| grep -oE '([0-9]{1,3}\.){3}[0-9]{1,3}' \| sort \| uniq -c \| sort -nr` |
| Logins SSH réussis | `grep "Accepted" auth.log` |
| Extraire toutes les IP uniques (IoC) | `grep -oE '([0-9]{1,3}\.){3}[0-9]{1,3}' f \| sort -u` |
| Activité d'une IP suspecte dans le temps | `grep '^1.2.3.4 ' access.log \| awk '{print $4}' \| cut -d: -f1,2 \| uniq -c` |

La recette générale d'un comptage, c'est **extraire → trier → compter → trier par fréquence** : `… | sort | uniq -c | sort -nr | head`.

---

## 9. Pièges et erreurs fréquentes

- **Variables non quotées** (`$1` au lieu de `"$1"`) : un chemin avec un espace devient deux arguments. Réflexe : toujours `"$1"`, `"$f"`.
- `2>&1 > f` au lieu de `> f 2>&1` : stderr finit à l'écran.
- `uniq` sans `sort` avant.
- `ls -l | awk` liste aussi les **dossiers** (taille 4096 octets) et casse sur les noms avec espaces (`$9` ne prend que le premier mot). Filtrer les fichiers : `awk '/^-/ && $5 > 1024 {print $9}'`.
- `for f in dir/*.log` quand il n'y a aucun `.log` : la boucle tourne une fois avec le texte littéral `dir/*.log`. Solution : `shopt -s nullglob` ou `[ -e "$f" ] || continue`.
- `read` sans `-r`, ou dernière ligne sans `\n` ignorée.
- Afficher « succès » sans vérifier que la commande a réussi : `usermod -L "$u" && echo "User $u locked"`.
- Respecter **à la lettre** la sortie attendue : `Waiting ...` ≠ `Waiting...` pour un correcteur automatique.
- `sed -i` sur un fichier de preuve en forensic : on ne modifie **jamais** l'original, on travaille sur une copie ou en flux.

---

## 10. Auto-test (café)

<details><summary><b>Q1.</b> Quels sont les numéros de stdin, stdout et stderr ?</summary>

0, 1 et 2.
</details>

<details><summary><b>Q2.</b> Quelle différence entre <code>cmd > f 2>&1</code> et <code>cmd 2>&1 > f</code> ?</summary>

Le premier envoie stdout et stderr dans f. Le second envoie stderr vers l'écran (là où pointait stdout au moment de la copie), puis seulement stdout dans f. Les redirections s'évaluent de gauche à droite.
</details>

<details><summary><b>Q3.</b> Que fait <code>exec > log.txt 2>&1</code> en haut d'un script ?</summary>

Il redirige les descripteurs du shell lui-même : toutes les commandes suivantes du script écrivent stdout et stderr dans `log.txt`, sans avoir à ajouter de redirection à chaque ligne.
</details>

<details><summary><b>Q4.</b> Par quoi est remplacé <code><(sort f)</code> ?</summary>

Par un chemin vers un pseudo-fichier (ex. `/dev/fd/63`) dont le contenu est la sortie de `sort f`. Ça permet de passer une sortie de commande à un outil qui attend un fichier, comme `diff`.
</details>

<details><summary><b>Q5.</b> Pourquoi utiliser <code>find -print0 | xargs -0</code> plutôt que <code>find | xargs</code> ?</summary>

Avec `-print0`/`-0`, les noms sont séparés par le caractère nul, le seul interdit dans un nom de fichier. Les noms contenant des espaces ou des retours à la ligne sont donc traités correctement.
</details>

<details><summary><b>Q6.</b> Avec <code>sed</code>, comment remplacer toutes les occurrences sans modifier le fichier ?</summary>

`sed 's/motif/remplacement/g' fichier` : sans `-i`, le résultat va sur stdout et l'original reste intact.
</details>

<details><summary><b>Q7.</b> La regex <code>([0-9]{1,3}\.){3}[0-9]{1,3}</code> valide-t-elle une vraie IPv4 ?</summary>

Non : elle accepte `999.999.999.999`. Pour une IP valide, chaque octet doit être limité à 0-255 : `(25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])`.
</details>

<details><summary><b>Q8.</b> Donne le one-liner du top 5 des IP dans un access.log.</summary>

`awk '{print $1}' access.log | sort | uniq -c | sort -nr | head -5`
</details>

<details><summary><b>Q9.</b> Quelle différence entre <code>while</code> et <code>until</code> ?</summary>

`while` boucle tant que la commande **réussit** (code 0). `until` boucle tant qu'elle **échoue**, donc jusqu'à ce qu'elle réussisse.
</details>

<details><summary><b>Q10.</b> Un ex-employé a son compte verrouillé avec <code>usermod -L</code>. Peut-il encore se connecter ?</summary>

Oui, s'il a une clé SSH autorisée : `-L` ne bloque que l'authentification par mot de passe. Il faut aussi expirer le compte, retirer ses clés et couper ses sessions.
</details>

<details><summary><b>Q11.</b> Pourquoi <code>ls -l dir | awk '$5 > 1024 {print $9}'</code> peut renvoyer un sous-dossier ?</summary>

Un dossier fait 4096 octets dans `ls -l`, donc il passe la condition. Il faut filtrer sur le type : `awk '/^-/ && $5 > 1024'`.
</details>

<details><summary><b>Q12.</b> Comment tester si un port TCP est ouvert en pur bash, sans netcat ?</summary>

`(echo > /dev/tcp/127.0.0.1/80) 2>/dev/null && echo ouvert`. Bash traduit `/dev/tcp/hôte/port` en connexion TCP.
</details>
