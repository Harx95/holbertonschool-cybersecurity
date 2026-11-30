# 🛡️ M1 · P1 — Linux Fundamentals & Security Baseline — Learning

> **Scénario :** « Toxic Legacy ». Lazy Larry a laissé un serveur plein de chmod 777, de mots de passe en clair, de SUID au hasard et de droits en trop. On audite et on corrige **par scripts déployés** (scp + ssh), jamais à la main.

> **TL;DR**
> 1. Les droits Linux : **qui** (user / group / others) × **quoi** (r / w / x). Sur un **dossier**, r/w/x n'ont pas le même sens que sur un fichier.
> 2. Les bits spéciaux : **SUID** (s'exécute en tant que le propriétaire → vecteur de privesc), **SGID** (sur un dossier : héritage du groupe), **Sticky** (sur un dossier : on ne supprime que ses propres fichiers).
> 3. Principe de **moindre privilège** : donner exactement ce qu'il faut, rien de plus (wrapper + sudo ciblé plutôt que groupe privilégié).

---

## 🗺️ 1. Vue d'ensemble : le workflow pro

```mermaid
sequenceDiagram
    participant K as 💻 Kali (local)
    participant T as 🖥️ Serveur cible
    K->>K: vi script.sh · chmod +x · test local
    K->>T: scp script.sh student@IP:/home/student/
    K->>T: ssh student@IP './script.sh'
    T-->>K: sortie + FLAG
    T->>K: scp student@IP:/home/student/N-flag.txt .
```

**Pourquoi ?** On n'improvise pas en prod. On prépare un script **connu et testé**, on le dépose et on l'exécute. Le même script peut tourner sur 500 serveurs : c'est le début de l'**Infrastructure as Code**.

| Commande | Rôle | Mémo |
|---|---|---|
| `ssh user@host` | Shell distant chiffré | `ssh user@host 'cmd'` exécute une seule commande |
| `scp src user@host:dst` | Copie **vers** la cible | Le `:` marque le côté distant |
| `scp user@host:src .` | Copie **depuis** la cible | Même syntaxe, sens inversé |
| `whoami` | Utilisateur **effectif** | Premier réflexe après un accès : « je suis qui ? » |

> 💡 **Effectif vs réel** : `sudo whoami` affiche `root`. Le processus tourne *en tant que* root, même si c'est toi qui l'as lancé. Garde cette idée en tête pour le SUID.

---

## 📁 2. Arborescence (FHS) : où regarder en sécu

| Dossier | Contient | Pourquoi ça intéresse un attaquant / défenseur |
|---|---|---|
| `/etc` | Configuration système | Mots de passe en clair, `passwd`, `shadow`, `sudoers`, `ssh/sshd_config` |
| `/var/log` | Journaux | Traces d'attaque… et backups oubliés (tâche 1) |
| `/var/www` | Sites web | Fichiers de config avec identifiants BDD |
| `/home` | Dossiers utilisateurs | Clés SSH, historiques (`.bash_history`) |
| `/root` | Home de root | Doit être inaccessible aux autres |
| `/usr/bin`, `/usr/local/bin` | Binaires | Chasse aux SUID (tâche 4), wrappers (tâche 7) |
| `/tmp` | Temporaire, écrivable par tous | Zone de dépôt classique d'outils malveillants (protégée par le sticky bit) |

---

## 🔐 3. Le modèle de permissions

### Lire une ligne `ls -l`

```
-rwxr-x---  1  larry  devs  4096  ...  script.sh
│└┬┘└┬┘└┬┘     └─┬─┘  └┬─┘
│ │  │  │        │     └── groupe propriétaire
│ │  │  │        └──────── utilisateur propriétaire
│ │  │  └─ others : ---  (0)
│ │  └──── group  : r-x  (5)
│ └─────── user   : rwx  (7)
└───────── type : - fichier · d dossier · l lien
```

### Octal ↔ symbolique

| r | w | x | = |
|---|---|---|---|
| 4 | 2 | 1 | additionner |

| Octal | Symbolique | Usage typique |
|---|---|---|
| `755` | `u=rwx,go=rx` | Scripts, dossiers publics |
| `644` | `u=rw,go=r` | Fichiers classiques |
| `600` | `u=rw,go=` | Clés privées, secrets |
| `640` | `u=rw,g=r,o=` | Logs lisibles par un groupe de service |
| `750` | `u=rwx,g=rx,o=` | Dossier réservé à un groupe |
| `777` | `a=rwx` | 🚨 **Jamais**. C'est la signature de Larry (CWE-732) |

### ⚠️ Fichier vs dossier : LE piège

| Bit | Sur un **fichier** | Sur un **dossier** |
|---|---|---|
| `r` | Lire le contenu | **Lister** les noms (`ls`) |
| `w` | Modifier le contenu | **Créer / supprimer / renommer** des entrées (avec `x`) |
| `x` | Exécuter | **Traverser** (`cd`, accéder aux fichiers dedans) |

> 🔑 **Supprimer un fichier dépend des droits du DOSSIER, pas du fichier.** Un fichier en `444` peut être supprimé par quiconque a `w+x` sur le dossier parent. C'est exactement ce que corrige le sticky bit.

### Ordre de vérification par le noyau

```mermaid
flowchart LR
    A[Accès demandé] --> R{UID = 0 ?}
    R -- oui --> OK[✅ root passe<br/>sauf exec : il faut au moins un x]
    R -- non --> B{Je suis le<br/>propriétaire ?}
    B -- oui --> U[Bits USER uniquement]
    B -- non --> C{Je suis dans<br/>le groupe ?}
    C -- oui --> G[Bits GROUP uniquement]
    C -- non --> O[Bits OTHERS]
```

> C'est la **première correspondance qui gagne**. Un propriétaire avec `---r--r--` ne peut **pas** lire son fichier, même si le groupe le peut.

---

## ⭐ 4. Les bits spéciaux

Un 4ᵉ chiffre octal se place **devant** les trois autres : `chmod 4755`, `chmod 2775`, `chmod 1777`.

| Bit | Octal | Symbolique | Sur un fichier | Sur un dossier | Affichage |
|---|---|---|---|---|---|
| **SUID** | `4000` | `u+s` | S'exécute avec les droits du **propriétaire** | (ignoré sous Linux) | `rws` |
| **SGID** | `2000` | `g+s` | S'exécute avec les droits du **groupe** | Les nouveaux fichiers **héritent du groupe** du dossier | `rws` (groupe) |
| **Sticky** | `1000` | `+t` | (obsolète) | On ne supprime **que ses propres** fichiers | `rwt` (others) |

- `s` / `t` minuscule = bit spécial **+ x** présent.
- `S` / `T` majuscule = bit spécial **sans** x, souvent une erreur de config.
- Exemple célèbre : `/tmp` est en `1777` (`drwxrwxrwt`).

### 🚨 Pourquoi le SUID est dangereux

```mermaid
flowchart LR
    S[student lance<br/>/usr/bin/vim-suid] --> P[Le process tourne<br/>en tant que ROOT]
    P --> E[":!/bin/sh" dans vim]
    E --> X[💀 shell root]
```

- Les SUID **légitimes** : `passwd` (doit écrire dans `/etc/shadow`), `sudo`, `su`, `mount`…
- Les SUID **anormaux** : `vim`, `bash`, `find`, `python`, `cp`… → tous sur **GTFOBins**, qui recense comment s'en servir pour escalader.
- Réflexe d'audit : comparer la liste des SUID à une baseline connue. Tu retrouveras ça en M11/M12 (Linux PrivEsc).

### Combos de la tâche 6 et 8

| Mode | Décomposition | Effet |
|---|---|---|
| `3775` | 1 (sticky) + 2 (SGID) · `rwxrwxr-x` | Dossier collaboratif : le groupe écrit, hérite du groupe, chacun protège ses fichiers |
| `2750` | 2 (SGID) · `rwxr-x---` | Dossier de logs : groupe hérité, lecture pour le groupe, **rien** pour others |

---

## 🧊 5. Au-delà de rwx : attributs et ACL

### `chattr`, les attributs étendus (tâche 5)

| Commande | Effet |
|---|---|
| `lsattr fichier` | Afficher les attributs (`----i---------`) |
| `chattr +i` | **Immutable** : personne, **même root**, ne peut modifier, renommer ou supprimer |
| `chattr -i` | Retirer (root uniquement) |
| `chattr +a` | **Append-only** : on ne peut qu'ajouter. Parfait pour protéger des logs |

> Un attaquant peut poser `+i` sur son malware ou sur une clé SSH backdoor pour résister au nettoyage. Si `rm` en root renvoie « Operation not permitted », le premier réflexe est `lsattr`.

### ACL : des permissions plus fines (tâches 7-8 : **interdites** !)

```bash
setfacl -m u:auditor:r fichier   # droit nominatif pour auditor
getfacl fichier                  # voir les ACL (ls -l affiche un "+")
setfacl -b fichier               # tout retirer
```

- Les ACL ajoutent des entrées par utilisateur ou par groupe au-delà de owner/group/others.
- Le **mask** plafonne les droits effectifs des entrées nommées. Après un `setfacl`, la colonne « groupe » de `ls -l` affiche le mask, pas le groupe !
- Elles sont puissantes, mais **invisibles au premier coup d'œil** : c'est pour ça que certains environnements les interdisent.

---

## 🧑‍⚖️ 6. Moindre privilège avec sudo (tâche 7)

**Problème :** `auditor` doit lire **un** fichier sensible, sans groupe privilégié et sans ACL.

```mermaid
flowchart LR
    A[auditor] -- "sudo audit-read-secret" --> W["/usr/local/bin/audit-read-secret<br/>root:root · 755<br/>cat chemin_EN_DUR"]
    W --> F[/var/www/html/secret_config.php]
    A -. "❌ sudo cat /etc/shadow" .-> X[refusé par sudoers]
```

| ✅ Bon | 🚨 Mauvais |
|---|---|
| `auditor ALL=(root) NOPASSWD: /usr/local/bin/audit-read-secret` | `auditor ALL=(root) NOPASSWD: /bin/cat *`, qui lit n'importe quoi |
| Chemin **en dur** dans le wrapper | Wrapper qui prend `$1` en argument |
| Wrapper `root:root` non modifiable par l'utilisateur | Wrapper écrivable par auditor, qui le remplace par `/bin/bash` → root |
| Fichier sudoers en `0440`, vérifié par `visudo -cf` | Fichier sudoers cassé, qui peut bloquer **tout** sudo |

> Règles sur `/etc/sudoers.d/` : un fichier dont le nom contient un `.` ou finit par `~` est **ignoré** silencieusement. Et pas de `NOPASSWD` sur un éditeur, un pager (`less`) ou un interpréteur : ils permettent tous de lancer un shell.

---

## 📜 7. Logs et logrotate (tâche 8)

- **SGID sur `/var/log/app`** : tout fichier créé, même par root, appartient au groupe `www-data`.
- **logrotate** recrée les fichiers après rotation. La directive `create` fixe leurs droits :

```
/var/log/app/*.log {
    create 0640 root www-data
}
```

→ root écrit, `www-data` lit, les autres n'ont rien.

---

## ⌨️ 8. Cheatsheet

### `find`

| Option | Sens |
|---|---|
| `-type f` / `-type d` | Fichier / dossier |
| `-size +1M` | Plus de 1 Mio (`-size -1M` ne trouve que les fichiers vides, à cause de l'arrondi !) |
| `-mtime -7` | Modifié il y a **moins** de 7 jours (`+7` = plus de 7 jours) |
| `-mmin -60` | Modifié il y a moins de 60 min |
| `! -name "*.gz"` | Négation (aussi `-not`) |
| `-perm -4000` | **Au moins** le bit SUID (les autres bits sont indifférents) |
| `-perm /6000` | SUID **ou** SGID (au moins un des bits) |
| `-perm 4755` | Mode **exactement** égal |
| `-user larry` / `-group devs` | Par propriétaire / groupe |
| `-perm -o+w` | Écrivable par tous, le chasseur de 777 |

### `grep`

| Option | Sens |
|---|---|
| `-r` / `-R` | Récursif (`-R` suit aussi les liens symboliques) |
| `-l` | Seulement les **noms de fichiers** |
| `-i` | Insensible à la casse |
| `-n` | Numéro de ligne |
| `-E` | Regex étendue (`password\s*=`) |
| `-v` | Inverser (lignes qui ne matchent pas) |

### Redirections et pipes

| Syntaxe | Effet |
|---|---|
| `2>/dev/null` | Jeter **stderr** (fd 2), donc les « Permission denied » |
| `>` / `>>` | Écraser / ajouter dans un fichier (stdout, fd 1) |
| `cmd1 \| cmd2` | stdout de cmd1 → stdin de cmd2 |
| `a && b` | b seulement si a réussit (code retour 0) |

### Pipeline de stats (tâche 3)

```bash
ls -l "$1" | awk 'NR>1 {print $3}' | sort | uniq -c | sort -nr | head -1
#           ↑ saute "total"   ↑ regroupe ↑ compte  ↑ tri décroissant ↑ top 1
```

---

## 🔍 9. Revue de tes scripts

| # | Verdict | Remarque |
|---|---|---|
| 0 | ✅ | `whoami` affiche l'utilisateur effectif (`id -un` fait pareil) |
| 1 | ✅ | `-mtime -7` est une interprétation raisonnable de « récemment » |
| 2 | ✅ | `-Rl` répond bien au besoin |
| 3 | ⚠️ **Bug latent** | `uniq -c` **avant** `sort` : `uniq` ne fusionne que les lignes **adjacentes**. Ça passe ici parce que `ls` trie par nom (a1…a5, b1…) et que les owners se retrouvent groupés. Avec des noms mélangés, le compte serait faux. La ligne `total 0` produit aussi une entrée vide. Fix : `awk 'NR>1{print $3}' \| sort \| uniq -c \| sort -nr \| head -1` |
| 4 | ✅ | Tu pourrais ajouter `2>/dev/null` par cohérence |
| 5 | ✅ | `&&` garantit qu'on ne supprime que si le déverrouillage a réussi |
| 6 | ✅ | `3775` = sticky + SGID + `rwxrwxr-x` |
| 7 | 🚨 **Contrainte violée** | L'énoncé interdit les ACL, or tu fais `setfacl`. Le wrapper ne marche que **par accident** : il est créé en `644` (sans x) et c'est le `setfacl …:x` qui ajoute un x via le mask, donc root peut l'exécuter. Fix : `chown root:root` + `chmod 755` sur le wrapper, sudoers en `chmod 440`, et idéalement `visudo -cf` pour valider |
| 8 | ⚠️ | Variables **non quotées** (`$1`, `$2`) : un chemin avec un espace casse tout. `"$1*.log"` suppose aussi un `/` final : sans lui, on obtient `/var/log/app*.log`. Plus robuste : `"${1%/}/*.log"` |

---

## ⚠️ 10. Pièges et erreurs fréquentes

- `uniq` sans `sort` avant → comptes faux.
- Oublier `2>/dev/null` → sortie polluée, et la correction automatique échoue.
- Confondre `-perm -4000`, `/4000` et `4000`.
- Croire que `chmod 444` empêche la suppression → c'est le dossier qui décide.
- `S` majuscule dans `ls -l` = bit spécial sans x, souvent une erreur.
- Fichier sudoers mal écrit ou en mauvais mode → sudo cassé pour tout le monde.
- Script de 2 lignes exigé : `wc -l` compte les `\n`, donc **le fichier doit finir par un retour à la ligne**.

---

## 🎓 11. Côté encadrant

| Question d'étudiant | Explication simple |
|---|---|
| « Pourquoi je peux supprimer un fichier qui ne m'appartient pas ? » | Supprimer, c'est modifier la **liste** du dossier → ce sont les droits du dossier qui comptent. |
| « C'est quoi la différence entre SUID et sudo ? » | SUID : le **binaire** porte le privilège, pour tout le monde. sudo : une **règle** dit qui peut lancer quoi en root, et c'est journalisé. |
| « Pourquoi pas juste ajouter auditor au groupe root ? » | Moindre privilège : il aurait accès à bien plus qu'un seul fichier. |
| « Mon script marche en local mais pas sur la cible » | Vérifier le shebang, le `chmod +x`, les fins de ligne (CRLF si édité sous Windows) et les différences d'utilisateur ou de droits. |
| « find renvoie plein de Permission denied » | C'est stderr → `2>/dev/null`. Expliquer les fd 0/1/2. |

Analogie dev : les permissions, c'est un **middleware d'autorisation**. Le noyau vérifie (owner → group → others) avant chaque accès, comme un `if (user.role …)` avant une route.

---

## 🔁 12. Auto-test (café ☕)

<details><summary><b>Q1.</b> Convertis <code>u=rwx,g=rx,o=</code> en octal.</summary>

`750`
</details>

<details><summary><b>Q2.</b> Un fichier est en <code>444</code> dans un dossier <code>777</code>. Bob (pas propriétaire) peut-il le supprimer ?</summary>

Oui. La suppression dépend des droits du **dossier** (w + x). Seul un sticky bit l'en empêcherait.
</details>

<details><summary><b>Q3.</b> Que fait <code>chmod 2770</code> sur un dossier ?</summary>

SGID + `rwxrwx---` : le propriétaire et le groupe ont tous les droits, les autres rien, et les fichiers créés héritent du groupe du dossier.
</details>

<details><summary><b>Q4.</b> Pourquoi <code>/usr/bin/passwd</code> a-t-il légitimement le SUID ?</summary>

Un utilisateur normal doit pouvoir changer son mot de passe, donc écrire dans `/etc/shadow`, qui appartient à root. Le SUID fait tourner `passwd` en root, et le programme limite lui-même ce qu'on peut faire.
</details>

<details><summary><b>Q5.</b> Différence entre <code>find -perm -4000</code> et <code>find -perm 4000</code> ?</summary>

`-4000` : au moins le bit SUID (le reste est libre). `4000` : mode **exactement** égal à `4000` (`---S------`), ce qui ne trouve quasi rien.
</details>

<details><summary><b>Q6.</b> <code>rm</code> en root renvoie « Operation not permitted ». Premier réflexe ?</summary>

`lsattr fichier` → probablement `i` (immutable). Ensuite `chattr -i` puis `rm`.
</details>

<details><summary><b>Q7.</b> Pourquoi la règle sudo <code>auditor ALL=(root) NOPASSWD: /bin/cat *</code> est-elle dangereuse ?</summary>

Le joker laisse auditor passer **n'importe quel chemin** : `sudo cat /etc/shadow`. Il faut un wrapper au chemin en dur.
</details>

<details><summary><b>Q8.</b> Dans <code>ls -l</code>, tu vois <code>-rwsr--r--</code> vs <code>-rwSr--r--</code>. Différence ?</summary>

`s` = SUID + exécutable. `S` = SUID **sans** x pour le propriétaire, donc incohérent et souvent une erreur de config.
</details>

<details><summary><b>Q9.</b> Pourquoi <code>sort</code> avant <code>uniq -c</code> ?</summary>

`uniq` ne fusionne que les lignes **consécutives** identiques. Sans tri, `alice bob alice` donne `1 alice, 1 bob, 1 alice`.
</details>

<details><summary><b>Q10.</b> Que signifie le <code>+</code> à la fin de <code>-rw-r-----+</code> ?</summary>

Le fichier a des **ACL**. Il faut un `getfacl` pour voir les vrais droits, et la colonne groupe affiche alors le mask.
</details>
