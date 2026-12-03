# Formation DevSecOps

### Investigation SCA

**Inspectez le fichier payload.yml. Quelle ligne est intéressante dans ce fichier ? Que fait cette ligne ?**


Dans `payload.yaml`, la ligne la plus intéressante est :

```YAML
- !!python/object/apply:subprocess.Popen [["PowerShell", "-Command", "dir"]]
```

Elle demande à PyYAML d’instancier `subprocess.Popen` avec une commande PowerShell exécutant `dir`.


**Regardez alors votre terminal. Que constatez-vous ?**

Le chargement du fichier via `yaml.FullLoader` exécute la commande, puis affiche le contenu du répertoire courant. Cela démontre une exécution de code arbitraire.

**Quel pourrait être le niveau de criticité de cette vulnérabilité  ? (LOW/MEDIUM/HIGH/CRITICAL)**

**CRITICAL** ou au minimum  **HIGH** , car une entrée YAML non fiable peut permettre d’exécuter des commandes sur le serveur.

**Quel est le composant vulnérable ?**

**PyYAML** , notamment sa fonction `yaml.load()` avec `FullLoader` dans `application.py`.

**Quel est le nom de la vulnérabilité ? (CVE-XXXX-XXXX)**

CVE-2020-1747

**Quel est le niveau réel de criticité de cette vulnérabilité ? D'après vous, pourquoi a-t-elle ce niveau ?**

**CRITICAL** , avec un score CVSS 3.1 de **9.8/10** (`AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`). Elle est critique parce que l’exploitation peut être réalisée à distance, simplement, sans authentification ni interaction utilisateur, avec un impact important sur la confidentialité, l’intégrité et la disponibilité.

**Imaginez une attaque exploitant cette vulnérabilité.**

Un utilisateur téléverse un fichier YAML malveillant sur `/uploaded`. Le serveur charge le fichier avec `FullLoader`; celui-ci exécute alors une commande permettant par exemple de lire des secrets, télécharger un shell inversé ou lancer une charge utile supplémentaire.

**A partir de quelle version cette vulnérabilité est-elle corrigée ?**

à partir de la version 5.3.1 

**Qu'est-ce qu'une CWE ?**
Une **CWE** — *Common Weakness Enumeration* — est une liste de catégories génériques de faiblesses logicielles, indépendantes d’un produit ou d’une vulnérabilité précise.

**Quelle est la CWE liée à cette vulnérabilité ?**
La CWE officielle associée à cette CVE est  **CWE-20 : Improper Input Validation** . On peut aussi parler de  **CWE-502 : Deserialization of Untrusted Data** , plus spécifique à ce cas.

**Quelle est la différence entre CWE et CVE ?**

- **CWE** décrit une catégorie de faiblesse générale : par exemple, désérialisation non sécurisée.
- **CVE** identifie une vulnérabilité concrète dans un produit ou une version précise : ici, CVE-2020-1747 dans PyYAML antérieur à 5.3.1.

### Investigation SAST

Dans l'onglet "Security" > "Code Scanning".

> 🔍 Quelle notification concerne le code qui a été ajouté précédemment ?
> *Uncontrolled data used in path expression* 

> 🔍 Quelle est la "Rule ID" de la notification ? Quelle vulnérabilité pourrait être possible au vu du nom de cette Rule ID ? 
>
> * `py/path-injection`
>
>
>
> * **Faiblesse possible :** traversée de répertoires ( *path traversal* ), pouvant permettre de lire des fichiers situés en dehors du dossier prévu.

> 🔍 Quelle sont les CWE associées ?
>
> * CWE-22, CWE-23, CWE-36, CWE-73 et CWE-99. Les CWE-22/23/36 décrivent plus précisément les différentes formes de traversée de répertoires. ([Documentation CodeQL](https://codeql.github.com/codeql-query-help/python/py-path-injection/))

14. Essayez d'exploiter la vulnérabiltié.

> 🔍 En quoi cette faiblesse est une vulnérabilité ?
>
> L’utilisateur contrôle une partie du chemin utilisé par `open()`. Sans contrôle de confinement au dossier autorisé, il peut demander à l’application de lire des fichiers locaux auxquels l’application a accès.

### Mise à jour des requirements :

```PowerShell
python -m pip freeze |
    Select-String -Pattern '^(colorama|flask|pyyaml)==' |
    ForEach-Object { $_.Line } |
    Set-Content -Encoding ascii .\requirements.txt
```

```Shell
python -m pip freeze | grep -Ei '^(colorama|flask|pyyaml)==' > requirements.txt
```

---

   ![HMP](https://github.com/user-attachments/assets/e7576c9a-c7bd-4150-aba2-9adee745a976)
