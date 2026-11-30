# M1 · P3 — Identity & Access Management — Learning

> **Scénario :** « The Identity Purge ». Sur srv-legacy-01, l'audit a trouvé des comptes fantômes en UID 0, des comptes de service avec un shell, des hashs MD5, une connexion root SSH autorisée et aucune politique de mot de passe. On construit des **outils d'audit et de durcissement réutilisables**, pas un correctif ponctuel.

> **TL;DR**
> 1. « **L'identité est le nouveau périmètre** » : un attaquant ne force plus le firewall, il vole un compte. Les identifiants volés sont le vecteur d'attaque n°1.
> 2. Trois fichiers à connaître par cœur : **`/etc/passwd`** (qui existe, UID, shell), **`/etc/shadow`** (hashs et expiration), **`/etc/group`** (appartenances). Plus **sudoers**, **sshd_config** et **PAM** pour contrôler l'accès.
> 3. Le cycle de vie complet : **auditer** (UID 0, shells, groupes, hashs) → **durcir** (SSH, PAM) → **contrôler** (onboarding sans mot de passe, sudo minimal).

---

## 1. `/etc/passwd` : l'annuaire des comptes

```
www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin
   $1   $2 $3 $4    $5       $6          $7
```

| Champ | Contenu | Point sécu |
|---|---|---|
| `$1` | Nom d'utilisateur | Un nom anodin (`support`, `backup2`) peut cacher une backdoor |
| `$2` | `x` = le hash est dans `/etc/shadow` | Un hash **directement ici** est lisible par tous (fichier en `644`) |
| `$3` | **UID** | C'est l'UID qui fait les droits, **pas le nom**. UID 0 = root, quel que soit le nom |
| `$4` | GID du groupe principal | |
| `$5` | Commentaire (GECOS) | |
| `$6` | Dossier home | |
| `$7` | Shell de connexion | `/usr/sbin/nologin` ou `/bin/false` pour un compte de service |

### Plages d'UID

| UID | Type | Shell attendu |
|---|---|---|
| `0` | root, **et seulement root** | `/bin/bash` |
| `1` à `999` | Comptes **système / service** (`daemon`, `www-data`, `sshd`…) | `nologin` / `false` |
| `1000+` | Comptes **humains** | Shell interactif |
| `65534` | `nobody` | `nologin` |

> **Pourquoi un compte UID 0 caché est une backdoor ?** Le noyau ne connaît que des numéros. Un compte `support` en UID 0 **est** root : il passe tous les contrôles de permissions. C'est une technique de persistance classique (MITRE ATT&CK T1136 *Create Account* et T1098 *Account Manipulation*).

### `nologin` vs `false`

- `/usr/sbin/nologin` : refuse la connexion et affiche un message poli.
- `/bin/false` : quitte immédiatement avec un code d'erreur.
- Dans les deux cas, si un attaquant exploite une faille web et tente de se connecter en `www-data`, il n'obtient **pas de shell interactif**. Avec `/bin/bash` (l'erreur de Larry), il en obtient un.

---

## 2. `/etc/shadow` : les mots de passe

```
alice:$6$Xy7z...salt...$K9a...hash...:19800:0:99999:7:::
  $1          $2                        $3   $4  $5  $6
```

| Champ | Contenu |
|---|---|
| `$1` | Nom |
| `$2` | Hash du mot de passe, au format `$id$sel$hash` |
| `$3` | Dernier changement (en jours depuis le 1er janvier 1970) |
| `$4` / `$5` | Âge minimum / maximum du mot de passe |
| `$6` | Jours d'avertissement avant expiration |
| `$7` / `$8` | Inactivité tolérée / date d'expiration du compte |

Le fichier est en `640 root:shadow` : seuls root et le groupe `shadow` peuvent le lire.

### Formats de hash

| Préfixe | Algorithme | Verdict |
|---|---|---|
| `$1$` | MD5 | **Cassé** : des milliards d'essais par seconde sur GPU |
| `$2a$` / `$2y$` | bcrypt | Bon (volontairement lent) |
| `$5$` | SHA-256 | Acceptable |
| `$6$` | SHA-512 | Recommandé (ancien défaut) |
| `$y$` | **yescrypt** | Défaut actuel de Debian, Ubuntu et Kali : conçu pour résister aux GPU |

> **Pourquoi MD5 est-il dangereux alors qu'il y a un sel ?** Le **sel** (valeur aléatoire par compte) empêche les tables précalculées (rainbow tables) et fait que deux mots de passe identiques n'ont pas le même hash. Mais il ne ralentit pas le calcul. Un bon algorithme de mot de passe doit être **lent** exprès : MD5 est rapide, donc le brute force l'est aussi.

### Valeurs spéciales du champ `$2`

| Valeur | Sens |
|---|---|
| `!` ou `!` devant un hash | Compte **verrouillé** (`passwd -l` / `usermod -L` ajoutent le `!`) |
| `*` | Pas de mot de passe utilisable (typique des comptes système) |
| *(vide)* | **Aucun mot de passe** : connexion sans mot de passe possible. Critique ! |

---

## 3. Groupes et appartenances

| Commande / fichier | Rôle |
|---|---|
| `/etc/group` | `docker:x:998:alice,bob` : nom, x, GID, **membres secondaires** |
| `id user` | UID, GID principal et tous les groupes |
| `id -Gn user` | Noms de tous les groupes, séparés par des espaces |
| `groups user` | Équivalent lisible |
| `getent group docker` | Interroge **toutes** les sources (fichiers locaux, LDAP…), pas juste `/etc/group` |

> Un utilisateur appartient à son **groupe principal** (champ 4 de `/etc/passwd`) **et** à ses groupes secondaires (dans `/etc/group`). Lire seulement `/etc/group` rate le groupe principal : c'est pourquoi on préfère `id -Gn`.

### Les groupes « équivalent root »

| Groupe | Pourquoi c'est presque root |
|---|---|
| `sudo` / `wheel` | Peut tout lancer en root (selon sudoers) |
| `docker` | Peut lancer un conteneur qui **monte `/` de l'hôte** et y obtenir un shell root |
| `lxd` | Même principe que docker |
| `disk` | Accès brut aux disques (`/dev/sda`) : lire `/etc/shadow` ou modifier n'importe quel fichier en contournant les permissions |
| `shadow` | Lit directement les hashs → les casser hors ligne |
| `adm` | Lit les logs système (fuite d'infos : commandes, tokens dans les URLs…) |

> Le principe : **tout ce qui donne accès à une ressource plus puissante que les permissions fichier** (le démon docker tourne en root, le disque brut ignore les droits) revient à donner root. Tu retrouveras ces groupes en M11/M12 (Linux PrivEsc).

---

## 4. Durcir SSH (tâche 3)

### Les directives clés de `/etc/ssh/sshd_config`

| Directive | Valeur sûre | Pourquoi |
|---|---|---|
| `PermitRootLogin` | `no` | On se connecte en utilisateur nommé puis `sudo` : traçabilité et un mot de passe de plus |
| `PasswordAuthentication` | `no` | Plus de brute force possible sur les mots de passe |
| `PubkeyAuthentication` | `yes` | Authentification par clé uniquement |
| `PermitEmptyPasswords` | `no` | |
| `MaxAuthTries` | `3` | Limite les essais par connexion |
| `AllowUsers` / `AllowGroups` | Liste blanche | Seuls ces comptes peuvent se connecter |
| `X11Forwarding` | `no` | Réduit la surface d'attaque |

### Le piège du « premier qui parle gagne »

```mermaid
flowchart LR
    A["sshd_config<br/>ligne 1 : Include sshd_config.d/*.conf"] --> B["50-cloud-init.conf<br/>PasswordAuthentication yes"]
    B --> C["... plus bas dans sshd_config<br/>PasswordAuthentication no"]
    C --> D["Résultat : yes !<br/>la 1re valeur lue l'emporte"]
```

- Pour la plupart des directives, **sshd garde la première valeur rencontrée**. Sur Ubuntu 22.04+, la ligne `Include /etc/ssh/sshd_config.d/*.conf` est **en haut** du fichier : un fichier de ce dossier peut donc écraser silencieusement ta config.
- La seule vérité, c'est la **configuration effective** : `sudo sshd -T | grep -iE 'permitrootlogin|passwordauthentication|pubkeyauthentication'`.

### Le workflow sûr

```bash
sudo cp /etc/ssh/sshd_config /etc/ssh/sshd_config.bak   # 1. sauvegarder
# 2. modifier
sudo sshd -t && sudo systemctl reload ssh               # 3. valider PUIS recharger
```

| Commande | Rôle |
|---|---|
| `sshd -t` | Teste la **syntaxe** (code retour ≠ 0 si erreur) |
| `sshd -T` | Affiche la **configuration effective** complète |
| `systemctl reload ssh` | Relit la config **sans couper** les sessions ouvertes (`ssh` sur Debian/Ubuntu, `sshd` sur RHEL) |

> **Règle d'or** : garde toujours une **deuxième session SSH ouverte** pendant que tu modifies la config. Si la nouvelle config te bloque, cette session te permet de réparer. Sinon, il faut un accès console physique.

---

## 5. PAM : les politiques d'authentification (tâche 4)

PAM (*Pluggable Authentication Modules*) est la couche qui décide **comment** on s'authentifie. `login`, `sshd`, `sudo` et `passwd` lui délèguent cette décision.

```mermaid
flowchart LR
    P["passwd / sshd / sudo"] --> PAM["PAM<br/>/etc/pam.d/"]
    PAM --> M1["pam_pwquality<br/>complexité"]
    PAM --> M2["pam_unix<br/>vérif. /etc/shadow"]
    PAM --> M3["pam_faillock<br/>verrouillage après N échecs"]
```

### Lire une ligne PAM

```
password  requisite  pam_pwquality.so  retry=3 minlen=12 minclass=3
  type    contrôle       module              options
```

| Type | Rôle |
|---|---|
| `auth` | Vérifier l'identité (mot de passe, clé, MFA) |
| `account` | Le compte est-il autorisé (expiré ? horaires ?) |
| `password` | Règles de **changement** de mot de passe |
| `session` | Actions à l'ouverture/fermeture de session |

| Contrôle | Si le module échoue |
|---|---|
| `required` | Échec final, mais on continue la pile (ne révèle pas quel module a échoué) |
| `requisite` | Échec **immédiat** |
| `sufficient` | Si le module **réussit**, on s'arrête là avec succès |
| `optional` | Ignoré sauf s'il est seul |

> **L'ordre compte** : `pam_pwquality` doit être placé **avant** `pam_unix` dans `common-password`, pour refuser un mot de passe faible avant qu'il soit enregistré.

### Options de `pam_pwquality`

| Option | Sens |
|---|---|
| `minlen=12` | Longueur minimale |
| `minclass=3` | Au moins 3 classes parmi : minuscules, majuscules, chiffres, spéciaux |
| `retry=3` | Nombre d'essais avant d'abandonner |
| `dictcheck=1` | Refuse les mots du dictionnaire |
| `enforce_for_root` | S'applique aussi à root |

Les mêmes options peuvent aussi aller dans `/etc/security/pwquality.conf`. Pour le **verrouillage après échecs** (anti brute force), c'est un autre module : `pam_faillock`.

> **Attention** : une ligne PAM erronée peut empêcher **toute** connexion, y compris sudo. Même règle que pour SSH : sauvegarde et session de secours.

---

## 6. Onboarding sans mot de passe (tâche 6)

**Le problème :** envoyer un mot de passe temporaire par mail, c'est l'exposer (boîte mail compromise, transfert, mot de passe jamais changé).

```mermaid
sequenceDiagram
    participant U as Nouvel employé
    participant A as Admin
    participant S as Serveur
    U->>U: ssh-keygen -t ed25519 (la clé privée ne quitte jamais son poste)
    U->>A: envoie sa clé PUBLIQUE (pas secrète)
    A->>S: useradd -m · passwd -l · ~/.ssh/authorized_keys
    U->>S: ssh user@serveur (authentifié par clé)
```

| Étape | Commande | Pourquoi |
|---|---|---|
| Créer le compte | `useradd -m -s /bin/bash user` | `-m` crée le home |
| Verrouiller le mot de passe | `passwd -l user` | Aucun mot de passe utilisable n'existe à voler |
| Dossier `.ssh` | `mkdir ~user/.ssh` + `chmod 700` | |
| Clé publique | `authorized_keys` en `chmod 600` | |
| Propriétaire | `chown -R user:user ~user/.ssh` | Sinon sshd refuse la clé |

> **Pourquoi des droits aussi stricts ?** Avec `StrictModes yes` (le défaut), **sshd ignore `authorized_keys`** si le fichier ou le dossier `.ssh` est modifiable par quelqu'un d'autre que l'utilisateur. Sinon, n'importe qui pourrait y ajouter sa propre clé.

> **Clé publique vs privée** : la clé **publique** se partage librement, c'est un cadenas. La clé **privée** reste sur le poste de l'utilisateur, c'est la seule clé qui l'ouvre. Rien de secret ne transite.

---

## 7. sudo en moindre privilège (tâche 7)

### Syntaxe d'une règle

```
junior  ALL = (root)  /usr/bin/systemctl restart apache2, /usr/bin/journalctl
 qui   hôtes  en tant que         commandes autorisées (chemins absolus)
```

| Élément | Sens |
|---|---|
| `(root)` | Peut lancer en tant que root uniquement. `(ALL)` autorise **n'importe quel utilisateur cible** : plus large |
| Commande **avec** arguments | Seuls ces arguments exacts sont autorisés (`restart apache2`, pas `stop`) |
| Commande **sans** argument | **Tous** les arguments sont autorisés |
| `NOPASSWD:` | Pas de mot de passe demandé → un compte volé = root immédiat sur ces commandes |
| `NOEXEC:` | Empêche la commande de lancer d'autres programmes (bloque les évasions de shell) |
| `%groupe` | Règle pour un groupe |

### Le piège des commandes « innocentes » : GTFOBins

Beaucoup de programmes permettent de **lancer un shell** depuis l'intérieur. S'ils tournent via sudo, ce shell est root.

| Commande autorisée | Évasion |
|---|---|
| `less`, `more`, `man` | `!sh` dans le pager |
| `vim`, `vi` | `:!sh` |
| `journalctl` | Ouvre la sortie dans `less` → `!sh` |
| `find` | `-exec /bin/sh \;` |
| `awk`, `python`, `perl` | Exécution de commande directe |

> **Conséquence pour la tâche 7** : autoriser `journalctl` via sudo, c'est potentiellement offrir un shell root via le pager. Parades : tag `NOEXEC:` sur la règle, ou ajouter `junior` au groupe `systemd-journal` (lecture des logs **sans** sudo du tout). Toujours vérifier une commande sur GTFOBins avant de l'autoriser.

### Valider avant d'installer

```bash
visudo -cf /etc/sudoers.d/junior   # vérifie CE fichier
visudo -c                          # vérifie toute la config sudo
```

- Les fichiers de `/etc/sudoers.d/` doivent être en `0440` et leur nom ne doit contenir ni `.` ni `~`, sinon ils sont ignorés.
- Une erreur de syntaxe dans sudoers peut **casser sudo pour tout le monde**. Le plus sûr : écrire dans un fichier temporaire, le valider avec `visudo -cf`, puis seulement le déplacer en place.
- `sudo -l -U junior` liste ce que junior a le droit de faire : parfait pour vérifier son travail.

---

## 8. Cheatsheet d'audit

| Question | Commande |
|---|---|
| Comptes en UID 0 autres que root | `awk -F: '$3==0 && $1!="root" {print $1}' /etc/passwd` |
| Comptes système avec un shell | `awk -F: '$3<1000 && $1!="root" && $7~/sh$/ {print $1}' /etc/passwd` |
| Comptes sans mot de passe | `sudo awk -F: '$2=="" {print $1}' /etc/shadow` |
| Hashs MD5 | `sudo awk -F: '$2 ~ /^\$1\$/ {print $1}' /etc/shadow` |
| Membres d'un groupe | `getent group docker` |
| Groupes d'un utilisateur | `id -Gn alice` |
| Droits sudo d'un utilisateur | `sudo -l -U alice` |
| Config SSH effective | `sudo sshd -T` |
| Clés SSH autorisées partout | `sudo find /home /root -name authorized_keys` |
| Dernières connexions | `last` / `lastlog` |
| Infos d'expiration | `sudo chage -l alice` |

---

## 9. Pièges et erreurs fréquentes

- Se fier au **nom** plutôt qu'à l'**UID** : un `admin` en UID 0 est root.
- `grep -w docker` pour tester un groupe : `-w` considère `-` comme une séparation, donc `docker-users` matche aussi. Il faut comparer les noms **exactement**, un par un.
- Lire seulement `/etc/group` et rater le groupe **principal** d'un utilisateur.
- `sed` sur `sshd_config` qui ne fait que **remplacer** : si la directive n'existe pas du tout, rien n'est ajouté.
- Oublier les fichiers de `/etc/ssh/sshd_config.d/` qui passent avant ta config. Vérifier avec `sshd -T`.
- `restart` au lieu de `reload`, ou pas de session de secours → lock-out.
- Placer `pam_pwquality` **après** `pam_unix`.
- Droits trop ouverts sur `~/.ssh` → la clé est ignorée et l'utilisateur ne comprend pas pourquoi.
- `NOPASSWD`, `(ALL)` et des commandes sans arguments dans sudoers → bien plus de droits que prévu.
- Autoriser via sudo une commande listée sur GTFOBins (`less`, `vim`, `journalctl`, `find`…).

---

## 10. Auto-test (café)

<details><summary><b>Q1.</b> Quels sont les 7 champs de <code>/etc/passwd</code> ?</summary>

Nom, `x` (mot de passe dans shadow), UID, GID, commentaire (GECOS), home, shell.
</details>

<details><summary><b>Q2.</b> Un compte <code>support</code> a l'UID 0. Quels sont ses droits ?</summary>

Exactement ceux de root : le noyau ne regarde que l'UID, pas le nom. C'est une backdoor classique.
</details>

<details><summary><b>Q3.</b> Pourquoi <code>www-data</code> ne doit-il pas avoir <code>/bin/bash</code> ?</summary>

Si un attaquant compromet l'application web, il pourrait obtenir un shell interactif avec ce compte. Avec `/usr/sbin/nologin`, la connexion interactive est refusée.
</details>

<details><summary><b>Q4.</b> Que signifient <code>$1$</code>, <code>$6$</code> et <code>$y$</code> dans <code>/etc/shadow</code> ?</summary>

MD5 (cassé), SHA-512 (recommandé), yescrypt (défaut actuel de Debian, Ubuntu et Kali).
</details>

<details><summary><b>Q5.</b> Le sel protège-t-il un hash MD5 contre le brute force ?</summary>

Non. Le sel empêche les tables précalculées et rend chaque hash unique, mais MD5 reste très rapide à calculer, donc le brute force reste rapide. Il faut un algorithme lent (bcrypt, yescrypt).
</details>

<details><summary><b>Q6.</b> Pourquoi le groupe <code>docker</code> équivaut-il à root ?</summary>

Le démon Docker tourne en root. Un membre du groupe peut lancer un conteneur qui monte `/` de l'hôte et y obtenir un shell root.
</details>

<details><summary><b>Q7.</b> Tu as mis <code>PasswordAuthentication no</code> mais les mots de passe marchent toujours. Que vérifies-tu ?</summary>

La config effective avec `sshd -T`, et les fichiers de `/etc/ssh/sshd_config.d/` : inclus en haut du fichier, ils sont lus en premier et la première valeur l'emporte. Vérifier aussi que le service a bien été rechargé.
</details>

<details><summary><b>Q8.</b> Différence entre <code>sshd -t</code> et <code>sshd -T</code> ?</summary>

`-t` teste la syntaxe. `-T` affiche la configuration effective complète.
</details>

<details><summary><b>Q9.</b> Différence entre <code>requisite</code> et <code>required</code> dans PAM ?</summary>

Les deux font échouer l'authentification si le module échoue. `requisite` arrête immédiatement, `required` continue la pile pour ne pas révéler quel module a échoué.
</details>

<details><summary><b>Q10.</b> Pourquoi sshd peut-il ignorer un <code>authorized_keys</code> pourtant correct ?</summary>

À cause de `StrictModes` : si `.ssh` ou `authorized_keys` est modifiable par un autre utilisateur, ou n'appartient pas au bon propriétaire, sshd refuse la clé. Il faut `700` sur `.ssh` et `600` sur `authorized_keys`.
</details>

<details><summary><b>Q11.</b> Pourquoi autoriser <code>journalctl</code> via sudo peut-il donner root ?</summary>

journalctl affiche sa sortie dans `less`, et `!sh` dans `less` lance un shell, avec les droits root puisque la commande tourne via sudo. Parade : `NOEXEC:` ou le groupe `systemd-journal`.
</details>

<details><summary><b>Q12.</b> Dans sudoers, que change le fait d'écrire une commande avec ou sans arguments ?</summary>

Avec arguments (`systemctl restart apache2`), seuls ces arguments exacts sont autorisés. Sans argument (`/usr/bin/systemctl`), tous les arguments le sont, donc n'importe quelle action sur n'importe quel service.
</details>
