# DNS Shield — le DNS chiffré sur Windows, en toute simplicité

[简体中文](README.md) | [English](README.en.md) | **Français** | [Español](README.es.md) | [繁體中文（香港）](README.zh-TW.md)

**Un interrupteur pour chiffrer les requêtes DNS de Windows — simple à configurer, vérifiable, avec un retour au DNS automatique en un clic.**

![Écran d'accueil de DNS Shield](docs/screenshots/01-home.png)

---

## Ce qu'est DNS Shield

DNS Shield fait une seule chose, et bien : **rendre le DNS chiffré accessible sans explorer les réglages de Windows, et montrer s'il fonctionne réellement.**

Windows 11 intègre DNS-over-HTTPS (DoH), mais l'option est enfouie, chaque fournisseur a sa propre adresse de modèle, et il faut gérer IPv4 / IPv6, plusieurs cartes réseau et le repli en clair. En Chine continentale, les fournisseurs DoH étrangers comme Cloudflare ou Google sont généralement injoignables en direct. DNS Shield regroupe ces étapes dans un interrupteur, vérifie le résultat et garde une récupération d'urgence prête.

Ce n'est ni une boîte à outils DNS universelle, ni un VPN : il ne chiffre pas le contenu des pages et ne masque pas votre IP publique. Il protège l'étape de recherche de domaine : les requêtes DNS du système passent par le canal chiffré choisi, et l'application signale clairement tout repli en clair, contournement ou état invérifiable.

---

## Fonctionnalités clés

### 10 fournisseurs DNS chiffrés avec test de débit

| National (Chine continentale) | Étranger |
| --- | --- |
| Alibaba AliDNS | Cloudflare |
| Tencent DNSPod | Google Public DNS |
| 360 Secure DNS | Quad9 |
| OneDNS Pure (ThreatBook) | AdGuard DNS |
| AdGuard Private (Ningping) | OpenDNS |

- Test de débit concurrent en un clic, trié par latence, avec recommandation automatique du fournisseur joignable le plus rapide.
- Raisons d'échec claires (délai dépassé, connexion réinitialisée, erreur de certificat, proxy injoignable, etc.).
- Sélection manuelle possible, avec indication de l'absence de données de test de débit.

### DNS chiffré natif de Windows (niveau système)

- Utilise DoH natif de Windows 11, pour toutes les applications et pas seulement le navigateur.
- Configure IPv4 et IPv6 sur les cartes physiques actives.
- Force `AllowFallbackToUdp` à désactivé : en cas d'échec du chiffrement, renvoie une erreur au lieu de retomber silencieusement sur le DNS en clair du fournisseur d'accès.
- Désactive la résolution multi-cartes simultanée de Windows pour limiter les fuites par d'autres cartes.
- Vérifie la prise en charge au démarrage et signale honnêtement un système non pris en charge.

### Redirection DNS locale et routage intelligent

- Écoute sur `127.0.0.1:53` et `[::1]:53` (UDP + TCP) et transmet les requêtes en HTTPS.
- Prend en charge les proxys locaux **HTTP / SOCKS5** (avec authentification) et le **proxy transparent / TUN** sans port local.
- **Routage intelligent** : les domaines nationaux vont directement à un DoH national, les domaines étrangers à un DoH étranger. Les domaines inconnus privilégient **l'étranger par défaut**, avec choix possible pour priorité nationale ou confidentialité (jamais envoyé d'abord à un DNS national).
- Sélection directe des DNS national / international sur l'accueil ; le mode « sans routage intelligent » envoie tous les domaines vers un seul résolveur chiffré.
- Listes fournies par `Loyalsoldier/v2ray-rules-dat` et `Loyalsoldier/geoip`, avec mise à jour automatique ou manuelle.
- Scanner de ports de proxy local intégré pour remplir les ports courants en un clic.

### Test de fuite DNS

Le test est divisé en **Configuration locale** et **Sortie DNS**, chacune avec quatre états : **Sûr / Avertissement / Échec / Inconnu**. Ce qui ne peut pas être vérifié est marqué Inconnu, jamais considéré comme sûr.

- **Configuration locale** : DNS IPv4 des cartes actives (et DNS IPv6 lorsque IPv6 est activé), paramètres DoH natifs de Windows, `AllowFallbackToUdp`, état d'écoute du DNS local, cartes non gérées et réglages DNS non protégés.
- **Sortie DNS** : fournisseur amont, IP réelle du résolveur récursif et son réseau / région, conformité aux attentes, cohérence de région entre sortie DNS et sortie du proxy. L'adresse observée est celle du résolveur récursif, pas l'IP publique de sortie du navigateur.
- Lorsque IPv6 n'est pas activé, IPv6 n'est pas concerné et ne génère ni avertissement ni « Inconnu ».
- Pas de test de chemin DNS faisant autorité qui obligerait l'utilisateur à déployer son propre domaine et serveur de test.

### Protection IPv6 et comportement fail-closed

- Le DNS IPv6 système n'est pointé vers `::1` qu'après le succès des écoutes UDP et TCP sur `[::1]:53` ; tout échec est signalé explicitement.
- Lorsque IPv6 est activé, vérifie le DNS IPv6 des cartes actives et les routes par défaut IPv6 pouvant contourner un proxy transparent ; sinon, aucune vérification IPv6 superflue.
- En cas d'échec de l'amont, du proxy ou du chemin TUN, renvoie `SERVFAIL` au lieu de passer silencieusement en clair. En cas d'échec de l'amont principal, une seule tentative d'urgence chiffrée avec Alibaba DoH est faite ; si elle échoue aussi, `SERVFAIL` est renvoyé.
- Nouvelle analyse après changement de carte ou de DNS, bascule Wi-Fi / Ethernet, connexion ou déconnexion VPN, réveil après veille et redémarrage du service. Ne modifie pas les cartes virtuelles Clash, VPN, Hyper-V ou WSL.
- « Rétablir le DNS automatique » et « Revenir à DHCP (automatique) » restent sur la page Paramètres DNS et préemptent les autres opérations pour rétablir d'abord la connectivité.
- La configuration DNS d'origine est restaurée à la sortie normale, au plantage, à la mise à jour et à la désinstallation.

### Protection contre les fuites WebRTC du navigateur (désactivée par défaut)

- L'accueil propose un interrupteur **Protection contre les fuites WebRTC du navigateur**, **désactivé par défaut**.
- S'applique à **Chrome, Edge et Brave** : des stratégies de navigateur interdisent l'UDP non proxifié exposant l'IP publique, complétées par des règles du pare-feu Windows bloquant l'UDP du navigateur et les ports STUN/TCP courants, ce qui corrige les versions d'Edge qui ignorent la stratégie.
- Prend effet après redémarrage du navigateur ; la désactivation restaure les stratégies d'origine et supprime les règles de pare-feu.
- Tant qu'elle est active, l'UDP direct du navigateur est limité : certains appels audio/vidéo web peuvent être affectés ; désactivez l'interrupteur pour les rétablir.

### Cœur d'arrière-plan autonome, la fenêtre n'est qu'une interface

- La redirection DNS locale, le routage intelligent, la vérification du proxy et la maintenance du DNS système sont assurés par un processus central d'arrière-plan autonome ; fermer la fenêtre ou un plantage de l'interface n'arrête pas la redirection.
- Rouvrir l'interface se reconnecte automatiquement au cœur actif ; seul un Quitter explicite demande au cœur de nettoyer et de restaurer le DNS système.
- Après une veille / hibernation, un changement réseau ou une écoute en échec, le cœur teste et reconstruit le DNS local automatiquement ; après 3 échecs consécutifs, le mode Fail-Safe restaure le DNS automatique pour éviter que la carte reste bloquée sur `127.0.0.1`.

### Expérience utilisateur et mises à jour automatiques

- Les actions longues (activation, désactivation, test de débit, test de fuite, diagnostic, application de configuration) affichent une fenêtre de progression avec étapes, animation et temps écoulé.
- Compare la version avec GitHub Releases au démarrage et à la demande ; une nouvelle version peut être téléchargée et remplacée automatiquement. Si l'installation automatique est impossible, une boîte de dialogue ouvre la page Releases.
- Cinq langues d'interface : chinois simplifié, chinois traditionnel (Hong Kong), anglais, français et espagnol, avec interface, rapports, messages d'erreur et README synchronisés et choix mémorisé.

---

## Captures d'écran

> Ces captures proviennent de l'interface réelle v1.3.0 ; les noms de réseaux et les adresses IP sont masqués.

| Test de débit | Test de fuite |
| --- | --- |
| ![Test de débit](docs/screenshots/02-speed.png) | ![Test de fuite](docs/screenshots/03-leak.png) |

| Proxy et diagnostic | Transfert DNS local et routage |
| --- | --- |
| ![Proxy et diagnostic](docs/screenshots/04-proxy.png) | ![Transfert DNS local et routage](docs/screenshots/08-local-dns.png) |

| Paramètres DNS | Guide d'utilisation |
| --- | --- |
| ![Paramètres DNS](docs/screenshots/06-dns-settings.png) | ![Guide d'utilisation](docs/screenshots/05-guide.png) |

Voir le **[Guide d’utilisation](docs/GUIDE.fr.md)** illustré pour les étapes détaillées : où se trouve chaque fonction, comment l'utiliser et comment récupérer en cas de problème.

---

## Téléchargement et utilisation

> Pour les étapes illustrées, voir le **[Guide d’utilisation](docs/GUIDE.fr.md)**.

### Configuration requise

| Élément | Exigence |
| --- | --- |
| Système | Windows 11 (21H2 / Build 22000 ou ultérieur) pour toutes les fonctions ; Windows 10 n'a pas de DoH système et sera signalé comme non pris en charge, mais la redirection locale, le test de débit, le diagnostic et la récupération restent disponibles |
| Environnement | WebView2 Runtime (inclus dans Windows 11 ; installable depuis Microsoft sur les anciens systèmes) |
| Autorisations | Droits administrateur requis pour modifier le DNS système et activer la protection WebRTC |

### Premier démarrage

1. Téléchargez l'archive sur la page **Releases** du dépôt.
2. Décompressez et vérifiez que `DNSShield.exe` et `WebView2Loader.dll` sont dans le **même dossier**.
3. Clic droit sur `DNSShield.exe` → **Exécuter en tant qu'administrateur**.
4. Lancez d'abord le **Test de débit** pour voir quels fournisseurs répondent et lesquels sont les plus rapides.
5. Choisissez un DNS et activez-le sur l'accueil, ou activez simplement l'interrupteur principal pour une sélection automatique.
6. Lancez un **Test de fuite**. Pour la protection WebRTC du navigateur, activez son interrupteur puis redémarrez le navigateur.

### FAQ

**Quelle différence avec le DNS sécurisé du navigateur ?**  
Le DNS sécurisé du navigateur ne couvre que ses propres requêtes. DNS Shield configure le DNS chiffré système de Windows pour toutes les applications ; il ne voit pas le DNS sécurisé activé dans un navigateur, un VPN ou une autre application.

**Pourquoi aucun élément IPv6 n'apparaît-il quand IPv6 est désactivé ?**  
IPv6 n'est pas concerné lorsqu'il est désactivé : aucun élément IPv6 ni avertissement « Inconnu » n'est généré.

**L'IP du résolveur récursif affichée est-elle mon IP publique ?**  
Non. C'est l'IP source utilisée par le résolveur récursif pour joindre un domaine d'écho, qui indique quel résolveur a traité la requête ; l'IP publique de sortie du navigateur est différente.

**Peut-on utiliser Cloudflare / Google en Chine continentale ?**  
Généralement pas en direct. Configurez un proxy local HTTP / SOCKS5 ou un proxy transparent / TUN dans Proxy et diagnostic, puis activez la redirection DNS locale avec un amont étranger. Les cinq fournisseurs nationaux fonctionnent directement en DoH système.

**Que faire si le réseau ne fonctionne plus après activation ?**  
Allez dans **Paramètres DNS** et cliquez sur **Revenir à DHCP (automatique)** ou **Rétablir le DNS automatique**, ou utilisez l'entrée d'urgence de la fenêtre de progression ; le DNS automatique système est restauré en priorité. Si l'application ne s'ouvre pas, utilisez la commande `netsh` indiquée dans l'interface.

**L'application envoie-t-elle mes données ?**  
Non. Aucun serveur de l'auteur ; configuration et journaux restent localement dans `%APPDATA%\DnsShield`. La vérification de mise à jour ne demande que les métadonnées GitHub Releases.

---

## Compiler depuis les sources

Prérequis : Rust (chaîne `x86_64-pc-windows-gnu`) + MinGW-w64 (pour `windres` et l'éditeur de liens).

```powershell
git clone https://github.com/woosphinx/DNS-Shield.git
cd DNS-Shield
cargo build --release
```

Le premier build télécharge les dépendances. Les produits sont dans `target\release\` : `DNSShield.exe` et `WebView2Loader.dll` (copié automatiquement par le script de build ; les deux doivent rester dans le même dossier lors de la distribution).

Voir [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) pour la structure du projet, les options CLI et les notes de développement.

---

## Historique des versions

### Ce qui change dans la v1.3.2 par rapport à la v1.3.1

**Optimisation de l'interface au repos :**

- Les animations permanentes de l'accueil ne s'exécutent que pendant une opération ; l'écran au repos ne se redessine plus en continu.
- Lorsque la fenêtre est masquée dans la zone de notification ou réduite, l'interrogation et les animations de l'interface sont mises en pause et WebView2 est masqué ; la réouverture actualise immédiatement l'état.
- Le cœur d'arrière-plan, la redirection DNS locale et le routage intelligent restent inchangés.

### Ce qui change dans la v1.3.1 par rapport à la v1.3.0

**Ajouté et amélioré :**

- **Cœur d'arrière-plan autonome** : la redirection DNS locale, le routage intelligent, la vérification du proxy et la maintenance du DNS système passent dans un processus d'arrière-plan séparé ; la fenêtre n'est qu'une interface de contrôle. Fermer la fenêtre ou un plantage de l'interface n'interrompt pas la redirection DNS, et rouvrir l'application se reconnecte automatiquement.
- **Auto-réparation après veille / hibernation** : le cœur teste l'écoute DNS locale et la reconstruit automatiquement après une veille, une hibernation ou un changement réseau ; après 3 échecs consécutifs, il applique le DNS automatique Fail-Safe pour que la carte ne reste pas bloquée sur `127.0.0.1`.
- **Sortie plus claire** : fermer la fenêtre ne ferme que l'interface ; Quitter explicitement permet au cœur de nettoyer la redirection locale et de restaurer le DNS d'origine.
- Interface et documentation synchronisées dans les cinq langues.

### Ce qui change dans la v1.3.0 par rapport à la v1.2.0

**Ajouté :**

- **Test de fuite DNS amélioré** : séparé en configuration locale et sortie DNS, affichant l'appartenance du résolveur, la conformité aux attentes et la cohérence avec la région de sortie du proxy ; les vérifications impossibles sont marquées Inconnu, IPv6 désactivé n'est pas concerné et aucun service de test faisant autorité à déployer soi-même n'est requis.
- **Protection DNS IPv6** : écrit `::1` uniquement après succès des écoutes IPv6 UDP / TCP 53, et vérifie le DNS IPv6 non protégé ainsi que les routes par défaut IPv6 pouvant contourner le proxy.
- **Surveillance dynamique des cartes réseau** : nouvelle vérification après changement de carte ou de DNS, bascule Wi-Fi / Ethernet, connexion ou déconnexion VPN, réveil et redémarrage du service.
- **Protection fail-closed et récupération d'urgence** : en cas d'échec de l'amont, du proxy ou du TUN, renvoie `SERVFAIL` au lieu de passer en clair ; sortie, plantage, mise à jour, désinstallation et « Rétablir le DNS automatique » restaurent la configuration d'origine.
- **Fenêtres de progression** : les actions longues affichent les étapes, une animation, le temps écoulé et un accès à la récupération d'urgence.
- **Mises à jour automatiques et vérification de version** : comparaison avec GitHub Releases et téléchargement/remplacement automatique ; repli sur une boîte de dialogue et la page Releases si nécessaire.
- **Protection contre les fuites WebRTC du navigateur** : interrupteur désactivé par défaut sur l'accueil, bloquant l'exposition de l'IP publique par UDP non proxifié pour Chrome, Edge et Brave via des stratégies navigateur et des règles de pare-feu Windows.
- **Bascule en mode DNS unique** : un clic sur l'accueil pour désactiver le routage intelligent et envoyer tous les domaines vers un seul résolveur chiffré.

**Améliorations et correctifs :**

- La politique des domaines inconnus en routage intelligent passe par défaut à **priorité étrangère**, avec priorité nationale ou confidentialité toujours sélectionnables.
- L'accueil met en avant quatre cartes d'état essentielles et la sélection DNS ; les réglages avancés sont sur leurs pages et dans « Informations avancées ».
- Correction de la pollution DNS de la poignée de main DoH via proxy local, des faux échecs Quad9 HTTP/2, des faux « Inconnu » de sortie proxy avec DNS national en mode unique et des écoutes IPv6 comptées comme protégées avant d'être prêtes.
- Correction des avertissements « Inconnu » lorsque IPv6 est désactivé, des textes dynamiques non traduits et des incohérences terminologiques en chinois traditionnel.
- Interface et documentation synchronisées en chinois simplifié, chinois traditionnel (Hong Kong), anglais, français et espagnol.

---

## Précisions sur la portée

DNS Shield modifie la configuration DNS du système ; ce n'est pas un outil de confidentialité universel. Le DNS chiffré masque les **domaines** interrogés, mais ne chiffre pas le contenu des pages et ne masque pas l'IP publique ; sites, empreintes d'appareil et motifs de trafic peuvent encore révéler des informations. La protection WebRTC empêche seulement le navigateur d'exposer l'IP publique par des canaux non proxifiés et ne remplace ni proxy ni VPN.

Comme l'outil touche aux réglages réseau du système, retenez l'emplacement de **Rétablir le DNS automatique** et **Revenir à DHCP (automatique)** sur la page Paramètres DNS avant de l'activer.