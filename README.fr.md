# DNS Shield — le DNS chiffré sur Windows, en toute simplicité

[简体中文](README.md) | [English](README.en.md) | **Français** | [Español](README.es.md) | [繁體中文（香港）](README.zh-TW.md)

**Un interrupteur pour chiffrer les requêtes DNS de Windows. On configure, on vérifie que ça marche, et un clic ramène le réseau automatique en cas de problème.**

![Fenêtre principale de DNS Shield](docs/screenshots/01-home.png)

---

## Ce qu'est DNS Shield

DNS Shield fait une seule chose : **permettre à ceux qui veulent utiliser le DNS chiffré de le faire sur Windows sans se battre avec les réglages système, et leur dire si la protection fonctionne réellement.**

Windows 11 intègre le DNS chiffré (DoH), mais l'option est cachée, chaque fournisseur a sa propre adresse de modèle, et il faut encore gérer IPv4/IPv6, plusieurs cartes réseau et le repli en clair. En Chine continentale, Cloudflare ou Google sont souvent inaccessibles en direct. DNS Shield rassemble ces étapes derrière un interrupteur, vérifie le résultat et prévoit une récupération simple.

Ce n'est pas une boîte à outils DNS universelle, ni un VPN, et il ne chiffre pas le contenu web. Il ne masque pas votre IP publique et ne remplace pas un proxy. Il protège l'étape de résolution de noms : les requêtes DNS passent par le chemin chiffré choisi, et l'application signale clairement quand des requêtes peuvent partir en clair, contourner la protection ou ne pas pouvoir être vérifiées.

---

## Les problèmes qu'il résout

- **Vous ne voulez pas étudier la configuration DoH de Windows.** Choisissez un fournisseur et cliquez sur Activer : adresse de modèle, DNS IPv4/IPv6 des cartes actives et blocage du repli en clair sont réglés d'un coup.
- **Vous avez activé le DNS chiffré sans savoir s'il fonctionne.** La page d'accueil affiche quatre états simples : chiffrement DNS, proxy DNS, DNS IPv6 et test de fuite DNS. Les détails techniques restent dans « Informations avancées ».
- **Vous voulez un DNS chiffré étranger depuis la Chine continentale.** Les requêtes système passent par un proxy local HTTP / SOCKS5 existant ou un proxy transparent / TUN comme Clash, avec un routage intelligent entre domaines nationaux et étrangers.
- **Le DNS chiffré a coupé votre connexion.** « Revenir au DNS automatique » reste toujours visible et prioritaire sur les autres opérations : le réseau d'abord, le chiffrement ensuite.

---

## Fonctionnalités

### Cinq langues d'interface, tenues à jour

Basculez entre 简体中文, 繁體中文（香港）, English, Français et Español dans le menu en haut à droite. Le choix est mémorisé sans redémarrage. Interface, rapports de test de fuite, messages d'erreur et README sont mis à jour ensemble ; les noms des fournisseurs restent leurs marques officielles.

### 10 fournisseurs DNS chiffrés, nationaux et étrangers

| Chine continentale | Étranger |
| --- | --- |
| Alibaba AliDNS | Cloudflare |
| Tencent DNSPod | Google Public DNS |
| 360 Secure DNS | Quad9 |
| OneDNS Pure (ThreatBook) | AdGuard DNS |
| AdGuard Private (Ningping) | OpenDNS |

- Test de vitesse simultané en un clic, trié par latence, avec recommandation du nœud le plus rapide accessible sur votre réseau.
- En cas d'échec, la cause réelle est indiquée (délai dépassé, connexion réinitialisée, erreur de certificat, proxy injoignable) avec la piste à vérifier.
- La sélection manuelle reste possible, avec un rappel qu'aucune mesure ne l'appuie.

### DNS chiffré natif de Windows (système)

- Utilise la prise en charge DoH native de Windows 11 : toutes les applications sont couvertes, pas seulement le navigateur.
- Configure IPv4 et IPv6 sur les cartes physiques actives.
- Force `AllowFallbackToUdp` à false : en cas d'échec DoH, Windows renvoie une erreur au lieu de revenir silencieusement au DNS en clair du fournisseur d'accès.
- Désactive la résolution multi-cartes de Windows pour limiter les fuites par une autre carte.
- Vérifie au démarrage si le système est compatible et le dit clairement, sans prétendre que la protection est active.

### Redirection DNS locale et routage intelligent

- Écoute sur `127.0.0.1:53` et `[::1]:53` (UDP + TCP) et transmet les requêtes en HTTPS.
- Prend en charge les proxys locaux **HTTP / SOCKS5** (avec identifiant/mot de passe) et le **proxy transparent / TUN** sans port local.
- **Routage intelligent** : les domaines nationaux vont directement à un DoH national, les domaines étrangers à un DoH étranger ; pour les domaines inconnus, la priorité étrangère est appliquée par défaut (directement au DoH étranger), avec possibilité de choisir priorité nationale ou confidentialité (jamais envoyé d'abord à un DNS national).
- Listes fournies par `Loyalsoldier/v2ray-rules-dat` et `Loyalsoldier/geoip`, avec mise à jour automatique ou manuelle.
- Scanner de proxy local intégré pour remplir les ports courants de Clash, v2rayN, etc.
- Si l'amont, le proxy ou le chemin TUN échoue, l'application renvoie `SERVFAIL` au lieu de passer silencieusement en clair. En cas d'échec de l'amont principal, une seule tentative d'urgence chiffrée avec Alibaba DoH est faite ; si elle échoue aussi, `SERVFAIL` est renvoyé.

### Test de fuite : configuration locale et sortie DNS

Le test est divisé en **Configuration locale** et **Sortie DNS**, chacune avec quatre états : **Sûr / Avertissement / Échec / Inconnu**. Ce qui ne peut pas être vérifié est marqué Inconnu, jamais considéré comme sûr par défaut. Lorsqu'IPv6 n'est pas activé, IPv6 n'est pas vérifié et ne génère aucun élément « Inconnu ».

- **Configuration locale** : DNS IPv4 de toutes les cartes actives (et DNS IPv6 lorsque le système a IPv6 activé), configuration DoH native de Windows, `AllowFallbackToUdp`, état d'écoute du DNS local, cartes non gérées et réglages DNS non protégés.
- **Sortie DNS** : affiche le fournisseur amont, l'IP réelle du résolveur récursif, son réseau/région, la conformité aux attentes et l'écart éventuel entre la région de sortie DNS et celle du proxy. L'adresse observée est **l'IP source du résolveur récursif**, pas l'IP publique utilisée par le navigateur pour visiter un site ; les deux ne sont jamais confondues.

> Le test de chemin DNS via un serveur faisant autorité dédié obligerait l'utilisateur ordinaire à déployer son propre domaine et service de test ; il n'est donc pas intégré et n'affiche plus « Inconnu » lorsqu'il est indisponible.

### Protection IPv6

- Le DNS IPv6 système n'est pointé vers `::1` qu'après le démarrage réussi des écoutes UDP et TCP sur `[::1]:53` ; en cas d'échec, l'erreur est signalée et aucune DNS `::1` invalide n'est écrite.
- Lorsqu'IPv6 est activé, teste séparément IPv6 UDP 53 et TCP 53 et vérifie si des cartes actives ont un DNS IPv6 non protégé.
- Lorsqu'IPv6 est activé, vérifie si la route IPv6 par défaut peut contourner le proxy transparent.
- Si IPv6 n'est pas activé sur le système, IPv6 n'entre pas en compte dans le test et ne produit ni avertissement ni « Inconnu » ; l'application n'impose pas IPv6.

### Surveillance des changements réseau

Relance le scan et les contrôles après l'apparition d'une carte, un changement d'adresse DNS, un passage Wi-Fi / Ethernet, la connexion ou déconnexion d'un VPN, l'ajout d'une carte virtuelle, la reprise après veille ou le redémarrage du service. Elle avertit en cas de carte active non gérée et ne modifie pas automatiquement le DNS des cartes VPN, Clash TUN, Hyper-V, WSL ou autres cartes virtuelles.

### Retour d'action et récupération d'urgence

- Activation, désactivation, test de vitesse, test de fuite, diagnostic, réglages de proxy, démarrage automatique et mises à jour affichent une fenêtre de progression avec étapes, animation et durée écoulée.
- Cette fenêtre conserve un bouton « Revenir au DNS automatique maintenant » qui interrompt les autres opérations et rétablit d'abord le DNS automatique : la connexion passe avant le chiffrement.
- La restauration DNS est gérée à la sortie normale, à l'arrêt anormal/plantage, lors d'une mise à jour ou d'une désinstallation : sortie normale restaure le DNS d'origine, sortie anormale est récupérée par le chien de garde, et l'état est affiché clairement sur l'accueil.
- Explique pourquoi les portails de connexion Wi-Fi publics ne s'ouvrent pas et fournit des commandes `netsh` manuelles.

### Mises à jour automatiques

- Vérifie GitHub Releases en arrière-plan au démarrage, ou manuellement via « Vérifier les mises à jour ».
- Si une nouvelle version existe, elle peut être téléchargée et remplacée après validation du fichier et sauvegarde de l'ancienne version.
- Si l'installation automatique est impossible, une boîte propose « Mettre à jour » pour ouvrir la page Releases dans le navigateur ; l'application ne prétend jamais avoir réussi.

### Autres détails

- **Fenêtre compacte** : `1000×700` par défaut, minimum `760×560` ; l'utilisateur courant n'a besoin que des quatre cartes d'état et de l'interrupteur principal.
- **Démarrage avec Windows** : via le Planificateur de tâches, lancement silencieux dans la zone de notification, compatible Windows 10 et 11.
- **Zone de notification** : fermer la fenêtre laisse la protection active ; le menu permet de changer de fournisseur, tester, vérifier les fuites, restaurer le DNS et quitter.

---

## Captures d'écran

> Ces captures proviennent du mode démonstration intégré (`--simulate`) et ne modifient pas les réglages réels de votre ordinateur.

| Test de vitesse | Test de fuite |
| --- | --- |
| ![Test de vitesse](docs/screenshots/02-speed.png) | ![Test de fuite](docs/screenshots/03-leak.png) |

| Proxy et diagnostic | Guide |
| --- | --- |
| ![Proxy et diagnostic](docs/screenshots/04-proxy.png) | ![Guide](docs/screenshots/05-guide.png) |

---

## Téléchargement et utilisation

### Configuration requise

| Élément | Exigence |
| --- | --- |
| Système | Windows 11 (21H2 / Build 22000 ou plus récent) pour toutes les fonctions. Windows 10 n'a pas de DNS chiffré système et l'indiquera ; la redirection locale, le test de vitesse, le diagnostic et la récupération restent disponibles. |
| Runtime | WebView2 Runtime (inclus dans Windows 11 ; disponible chez Microsoft pour les anciens systèmes) |
| Droits | Modifier le DNS système demande les droits administrateur |

### Premier démarrage

1. Téléchargez l'archive ZIP depuis la page **Releases** du dépôt.
2. Extrayez-la en gardant `DNSShield.exe` et `WebView2Loader.dll` dans le **même dossier**.
3. Clic droit sur `DNSShield.exe` → **Exécuter en tant qu'administrateur**.
4. Au premier lancement, ouvrez **Test de vitesse** pour voir quels fournisseurs répondent et lesquels sont les plus rapides.
5. Dans **Paramètres DNS**, choisissez un fournisseur et cliquez sur **Activer**, ou activez l'interrupteur principal pour tester et choisir automatiquement.
6. Lancez **Test de fuite** une fois. Les utilisateurs courants n'ont besoin que des quatre états et du résultat global ; développez **Informations avancées** pour les détails.

### FAQ

**Quelle différence avec le DNS sécurisé du navigateur ?**
Le DNS sécurisé du navigateur ne couvre que ce navigateur. DNS Shield configure le DNS chiffré au niveau de Windows pour toutes les applications, mais ne voit pas le DNS sécurisé propre au navigateur, un VPN ou une application avec son propre DNS. Vérifiez-les séparément.

**Que signifient Sûr / Avertissement / Échec / Inconnu dans le test de fuite ?**
Sûr : le contrôle est réussi ; Avertissement : anomalie de configuration ou écart de région ; Échec : un chemin en clair ou un contournement explicite a été trouvé ; Inconnu : la vérification n'a pas pu être faite. Inconnu ne veut pas dire sûr — suivez l'explication affichée.

**Et si IPv6 n'est pas activé ? Pourquoi n'y a-t-il aucun élément IPv6 ?**
Si IPv6 n'est pas activé, IPv6 n'est pas concerné : le test ne génère aucun élément IPv6 et n'affiche ni « Inconnu » ni avertissement. Le DNS IPv6, les écoutes UDP/TCP 53 et les routes IPv6 par défaut ne sont vérifiés que lorsque IPv6 est réellement activé.

**L'IP du résolveur récursif est-elle mon IP publique ?**
Non. C'est l'IP source utilisée par un résolveur récursif pour interroger un domaine d'écho. Elle indique seulement quel résolveur a traité la requête ; l'IP publique de sortie du navigateur est autre chose.

**Affiche-t-il un décalage entre la région de sortie DNS et celle du proxy ?**
Oui. Le test de sortie DNS affiche la région du résolveur à côté de la région de sortie actuelle du proxy. Quand l'identification est fiable, il indique si elles concordent ; sinon il affiche Inconnu sans conclure à tort.

**Peut-on utiliser Cloudflare ou Google depuis la Chine continentale ?**
Généralement pas en direct. Configurez un proxy local HTTP / SOCKS5 ou un proxy transparent / TUN dans **Proxy et diagnostic**, puis activez la redirection DNS locale vers un amont étranger. Les cinq fournisseurs nationaux fonctionnent directement en DNS chiffré système.

**J'ai activé et je n'ai plus Internet, que faire ?**
Ouvrez DNS Shield et cliquez sur **Revenir au DNS automatique** ou **Restaurer le DNS automatique**, ou utilisez le bouton d'urgence en bas de la fenêtre de progression. Le DNS automatique est rétabli en priorité pour retrouver le réseau. Si l'application ne démarre pas, utilisez la commande `netsh` indiquée dans l'interface.

**Le portail de connexion Wi-Fi ne s'ouvre pas ?**
Cliquez sur **Revenir à DHCP**, connectez-vous et vérifiez la connexion, puis réactivez le DNS chiffré.

**L'application envoie-t-elle mes données ?**
Non. Aucun serveur de l'auteur ; réglages et journaux restent dans `%APPDATA%\DnsShield`. La vérification des mises à jour demande seulement les informations de version GitHub, sans envoyer vos réglages ni votre historique.

**Comment désinstaller complètement ?**
Désactivez le DNS chiffré et restaurez le DNS d'origine, désactivez le démarrage avec Windows, quittez l'application puis supprimez son dossier ; vous pouvez aussi supprimer `%APPDATA%\DnsShield`.

---

## Compiler depuis les sources

Prérequis : Rust (chaîne GNU `x86_64-pc-windows-gnu`) et MinGW-w64 (pour `windres` et l'éditeur de liens).

```powershell
git clone https://github.com/woosphinx/DNS-Shield.git
cd DNS-Shield
cargo build --release
```

Le premier build télécharge les dépendances ; une fois en cache, ajoutez `--offline`. Sorties dans `target\release\` : `DNSShield.exe` et `WebView2Loader.dll` (copiée par le script de build ; les deux doivent être dans le même dossier).

Pour l'architecture, les options en ligne de commande et le développement, voir [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md).

---

## Historique des versions

**v1.3.0** (2026-12-19) — mise à jour de sécurité et d'ergonomie par rapport à v1.2.0 sur GitHub.

Nouveautés :

- **Test de fuite DNS** : deux parties, configuration locale et sortie DNS. La configuration locale couvre le DNS IPv4 des cartes actives (et IPv6 lorsque IPv6 est activé), DoH natif Windows, AllowFallbackToUdp, l'état du serveur DNS local, les cartes non gérées et les DNS non protégés ; la sortie DNS montre le fournisseur amont, l'IP et réseau/région du résolveur récursif, la conformité aux attentes et la cohérence avec la sortie du proxy. Ce qui ne peut pas être vérifié s'affiche comme « Inconnu », jamais comme sûr par défaut ; IPv6 n'est pas vérifié lorsqu'il est désactivé, et aucun test de chemin DNS faisant autorité n'est intégré à la charge de l'utilisateur.
- **Protection IPv6 DNS** : en mode redirection locale, le DNS IPv6 système n'est réglé sur ::1 qu'après confirmation que les écoutes IPv6 UDP 53 et TCP 53 sont actives ; tout échec est signalé explicitement et aucune DNS invalide n'est écrite. Lorsqu'IPv6 est activé, vérifie les DNS IPv6 non protégés et les routes par défaut IPv6 pouvant contourner le proxy ; IPv6 désactivé n'est pas traité comme un risque.
- **Surveillance dynamique des cartes réseau** : nouvelle analyse après l'arrivée d'une carte, un changement de DNS, un passage Wi-Fi/Ethernet, une connexion/déconnexion VPN, l'ajout d'une carte virtuelle, la reprise après veille ou le redémarrage du service. Les cartes physiques et virtuelles sont distinguées pour ne pas modifier aveuglément Clash, VPN, Hyper-V ou WSL.
- **Fail Closed et récupération d'urgence** : aucun retour silencieux au DNS en clair si le DoH amont échoue, si le proxy HTTP/SOCKS5 tombe, si Clash TUN est désactivé, si le réseau est coupé, si l'écoute IPv6 échoue ou si le service DNS local s'arrête anormalement. La redirection locale renvoie SERVFAIL ; le DoH système garde AllowFallbackToUdp=false et vérifie l'état réel ; le DNS d'origine est restauré à la sortie, au crash, à la mise à jour et à la désinstallation ; « Revenir au DNS automatique » priorise et annule les autres opérations pour rétablir la connexion.
- **Progression des opérations** : les actions longues (activation, désactivation, test de vitesse, test de fuite) affichent une fenêtre avec étapes, animation, temps d'attente et bouton d'urgence « Revenir au DNS automatique ».
- **Mises à jour automatiques et vérification de version** avec GitHub Releases, téléchargement/remplacement intégré et repli vers la page Releases.
- **Cinq langues synchronisées** : chinois simplifié, chinois traditionnel (Hong Kong), anglais, français et espagnol pour l'interface, les rapports, les erreurs et les README.

Corrections :

- Handshake DoH via proxy cassé par une double résolution DNS alors que le proxy fonctionnait.
- Quad9 DoH exigeant HTTP/2 mais marqué en échec sur HTTP 505.
- Chaînes dynamiques non traduites, terminologie traditionnelle incohérente et entrées corrompues du dictionnaire i18n.
- IPv6 compté comme protégé avant que le serveur DNS IPv6 ne fonctionne réellement.
- Absence de retour visuel pendant les opérations longues.

Améliorations :

- Page d'accueil simplifiée en quatre cartes d'état : chiffrement DNS, proxy DNS, IPv6 DNS et test de fuite DNS ; les détails techniques sont dans « Informations avancées ».
- Cinq README réécrits comme une présentation produit claire.

**v1.2.0** (2026-12-18) — routage DNS intelligent Chine/étranger, fenêtre d'accueil compacte, proxy transparent / TUN, mise à jour automatique des listes.

**v1.1.1** (2026-12-18) — correction de l'icône manquante dans la zone de notification au démarrage et de l'activation de la fenêtre ; réparation des anciens chemins de tâche de démarrage.

**v1.1.0** (2026-12-18) — cinq langues d'interface (chinois simplifié, chinois traditionnel de Hong Kong, anglais, français, espagnol) et README correspondants.

**v1.0.0** (2026-12-17) — première version publique : 10 fournisseurs DNS chiffrés, test de vitesse et sélection automatique, DoH système Windows 11, redirection DNS locale avec proxy local, test de fuite, récupération d'urgence, démarrage avec Windows et zone de notification.

---

## Précisions sur la portée

DNS Shield modifie les réglages DNS du système et n'est pas un outil de confidentialité universel. Le DNS chiffré masque seulement les **domaines** consultés ; il ne chiffre pas le contenu des pages et ne masque pas votre IP publique. Les sites, les empreintes d'appareil et les caractéristiques du trafic peuvent encore révéler des informations.

L'application touche aux réglages réseau. La récupération se veut à un clic, mais il reste utile de savoir où se trouve « Revenir au DNS automatique » avant de commencer. Si DNS Shield vous est utile, une étoile est toujours appréciée.