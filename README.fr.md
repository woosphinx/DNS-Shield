# DNS Shield — chiffrement DNS système et protection contre les fuites pour Windows

**Faites passer les requêtes DNS par un canal chiffré et gardez le contrôle sur la résolution de noms.**

[简体中文](README.md) | [繁體中文（香港）](README.zh-TW.md) | [English](README.en.md) | **Français** | [Español](README.es.md)

![Écran d'accueil de DNS Shield](docs/screenshots/01-home.png)

DNS Shield est un outil de chiffrement DNS et de protection contre les fuites pour Windows. Il rassemble dans un interrupteur les étapes nécessaires pour utiliser le DNS chiffré natif de Windows 11 et propose aussi la redirection DNS locale, le routage intelligent entre domaine national et étranger, le test de fuites DNS, la protection IPv6 et la récupération après incident pour Windows 10 et 11. Si vous voulez utiliser un DNS chiffré de façon fiable sur un réseau en Chine continentale, ou vérifier où partent les requêtes DNS lorsque vous utilisez un proxy comme Clash / mihomo, il vous évite de modifier le registre, d'assembler des modèles DoH et de vérifier chaque réglage à la main.

Contrairement à un simple changeur de DNS, DNS Shield ne remplace pas seulement les adresses : il vérifie le chemin réel de résolution, signale une erreur lorsque les requêtes chiffrées échouent ou que le proxy se déconnecte, et restaure les réglages système après un arrêt anormal. Contrairement au DNS sécurisé du navigateur, il gère le DNS système de Windows pour les programmes qui utilisent le résolveur du système ; le DNS sécurisé d'un navigateur, un VPN ou un DNS chiffré intégré à une application peuvent toujours agir séparément. Ce n'est pas un VPN ni un proxy pour tout le trafic : il ne transporte pas le trafic web ou des applications et ne modifie pas votre IP publique.

## Quand l'utiliser

- Vous voulez utiliser Alibaba AliDNS, Tencent DNSPod, Cloudflare, Google ou un autre DNS chiffré sous Windows sans configurer à la main les modèles et les cartes réseau.
- Vous voulez que les domaines nationaux passent par un DNS national et les domaines étrangers par un DNS chiffré étranger, les domaines inconnus privilégiant l'étranger par défaut.
- Vous faites tourner un proxy HTTP / SOCKS5 local ou un proxy transparent / TUN et refusez que le DNS retombe silencieusement sur le DNS en clair du fournisseur d'accès lorsque le proxy tombe.
- Vous voulez vérifier si le DNS système pointe encore vers la redirection locale, si un DNS IPv6 reste sans protection et si le résolveur récursif réel correspond aux attentes.
- Vous voulez détecter les expositions liées au multi-cartes Windows, à IPv6 ou au WebRTC du navigateur et activer une protection auxiliaire ponctuelle.
- Votre PC se met en veille ou en hibernation et vous voulez que le DNS local se rétablisse automatiquement au réveil, sans laisser la carte réseau bloquée sur `127.0.0.1`.

> DNS Shield n'a pas pour objectif de masquer votre IP publique, de contourner des restrictions d'accès réseau ni de chiffrer le contenu des pages.

## Fonctionnalités clés

### A. Dix fournisseurs DNS publics avec test de vitesse concurrent

**Ce que vous pouvez faire :** choisir parmi 10 fournisseurs DoH : Alibaba AliDNS, Tencent DNSPod, 360 Secure DNS, OneDNS Pure et AdGuard Private (Ningping) en Chine continentale ; Cloudflare, Google Public DNS, Quad9, AdGuard DNS et OpenDNS à l'étranger. Un clic sur **Test de vitesse** teste tous les fournisseurs en parallèle, les trie par latence et recommande le plus rapide et joignable sur le réseau actuel.

**Ce que cela apporte :** plus besoin de chercher les adresses DoH, de tester la connectivité un par un ni de deviner quel fournisseur est le plus rapide.

**Précisions et limites :** les résultats reflètent la latence de votre réseau, de votre proxy et de votre fournisseur d'accès à cet instant, pas un classement permanent. Si vous choisissez manuellement un fournisseur sans données de test, l'interface vous le signale. Le DNS étranger peut ne pas être joignable directement sur certains réseaux et nécessite alors un proxy et la redirection DNS locale.

### B. DoH natif de Windows (Windows 11)

**Ce que vous pouvez faire :** dans **Paramètres DNS**, choisir un fournisseur et activer le DNS chiffré. Le DoH natif de Windows 11 prend en charge les DNS IPv4 et IPv6 des cartes physiques actives. La résolution multi-cartes simultanée de Windows peut aussi être désactivée pour limiter les fuites par d'autres cartes.

**Ce que cela apporte :** les requêtes système passent par DoH sans dépendre d'un processus de redirection local, et Windows peut continuer à utiliser le DNS chiffré configuré si l'application s'arrête anormalement.

**Précisions et limites :** nécessite Windows 11 Build 22000 ou ultérieur ainsi que la commande système `Add-DnsClientDohServerAddress`. Windows 10 ne prend pas en charge ce mode et doit utiliser la redirection DNS locale. Le mode strict interdit tout repli vers un DNS UDP en clair. Un instantané des réglages DNS est enregistré avant l'activation et restauré à la désactivation, à la sortie explicite, via **Rétablir le DNS automatique** ou **Revenir à DHCP (automatique)**.

### C. Redirection DNS locale et prise en charge des proxys

**Ce que vous pouvez faire :** dans **Proxy et diagnostic**, activer la redirection DNS locale pour que Windows envoie les requêtes à `127.0.0.1:53` et `[::1]:53`, puis le cœur d'arrière-plan les transmet en HTTPS à votre DNS amont chiffré. Prise en charge de la connexion directe, des proxys HTTP CONNECT locaux, des proxys SOCKS5 (avec nom d'utilisateur et mot de passe facultatifs) et du proxy transparent / TUN. Vous pouvez utiliser un seul amont ou activer le routage intelligent. Un scanner intégré détecte les ports de proxy locaux courants.

**Ce que cela apporte :** Windows 10 peut utiliser le DNS chiffré ; un DoH étranger reste accessible via un proxy local ; les domaines nationaux et étrangers peuvent utiliser des amonts différents ; et en cas d'échec du proxy ou de l'amont, DNS Shield ne bascule pas discrètement vers le DNS en clair.

**Précisions et limites :** la redirection locale occupe UDP et TCP sur `127.0.0.1:53` et `[::1]:53` ; si un autre logiciel utilise le port 53, le démarrage échoue. Le mode proxy transparent / TUN vérifie d'abord l'environnement TUN et le chemin DoH réel ; s'il ne peut pas confirmer que le trafic passe par le TUN, il ne se connecte pas directement à un amont étranger. La redirection locale tourne dans un cœur d'arrière-plan autonome : fermer la fenêtre ou quitter l'interface ne l'arrête pas. Choisir **Quitter** arrête la redirection et restaure le DNS d'origine.

### D. Routage intelligent national / étranger

**Ce que vous pouvez faire :** choisir un DNS national et un DNS international dans **Accueil → Choix du DNS** ou dans **Proxy et diagnostic → Transfert DNS local**. Les domaines nationaux reconnus vont directement à l'amont national ; les domaines étrangers passent par la route proxy configurée vers l'amont étranger. Les domaines inconnus privilégient **l'étranger par défaut** et peuvent être réglés sur **priorité nationale** ou **confidentialité d'abord**. L'accueil propose aussi le mode DNS unique **Ne pas utiliser le routage intelligent** en un clic, qui envoie tous les domaines au même résolveur chiffré.

**Ce que cela apporte :** les domaines nationaux obtiennent une résolution plus rapide et des réponses géographiques plus justes, tandis que les domaines étrangers passent par une résolution chiffrée à l'étranger. Les utilisateurs soucieux de confidentialité peuvent choisir confidentialité d'abord pour qu'un domaine inconnu ne soit jamais envoyé d'abord à un DNS national.

**Précisions et limites :** les listes viennent des listes de domaines `v2ray-rules-dat` et de la base d'IP chinoises `geoip` de Loyalsoldier. L'application vérifie les mises à jour après le démarrage (environ toutes les 6 heures, sans nouveau téléchargement dans les 24 heures) et vous pouvez cliquer manuellement sur **Mettre à jour les règles**. En priorité nationale, si l'amont national renvoie une IP hors Chine continentale, la requête est envoyée à l'amont étranger ; en confidentialité d'abord, seul l'amont étranger est interrogé et un échec reste un échec sans repli national. Les listes contiennent forcément des erreurs de classement ; passez au mode DNS unique si nécessaire.

### E. Test de fuites DNS et inspection de la sortie

**Ce que vous pouvez faire :** dans **Test de fuites**, consulter séparément **Configuration locale** et **Sortie DNS**. Chaque élément affiche l'un des quatre états : **Sûr / Avertissement / Échec / Inconnu**. La page liste chaque problème, son conseil, ainsi que des informations sur le fournisseur amont et le résolveur récursif réel.

**Ce que cela apporte :** détecter un DNS de carte réseau revenu en automatique, un DNS IPv6 non protégé, une redirection locale arrêtée, une carte non gérée ou un repli du mode chiffré ; vérifier aussi si le résolveur récursif qui traite les requêtes correspond aux attentes.

**Précisions et limites :** si IPv6 n'est pas activé, aucun élément IPv6 n'est généré et aucun avertissement ou « Inconnu » n'apparaît pour IPv6. Les vérifications impossibles restent **Inconnu** et ne sont jamais considérées comme sûres. Cette fonction ne voit pas les réglages DNS configurés séparément dans chaque navigateur, VPN ou application.

### F. Protection IPv6 et récupération après incident

**Ce que vous pouvez faire :** lorsque la redirection locale est activée, DNS Shield ne pointe le DNS IPv6 système vers `::1` qu'après le succès des écoutes UDP et TCP sur `[::1]:53`. Un échec d'écoute est signalé explicitement et aucun `::1` obsolète n'est laissé. Si IPv6 est activé, le test de fuites inspecte le DNS IPv6 des cartes actives et les routes par défaut IPv6 susceptibles de contourner un proxy transparent.

**Ce que cela apporte :** réduire le risque que l'IPv4 soit chiffré alors que les requêtes IPv6 contournent le chiffrement ou le proxy, sans forcer IPv6 lorsque celui-ci est désactivé.

**Précisions et limites :** le fonctionnement est Fail Closed : en cas d'échec de l'amont, du proxy ou du TUN, la redirection locale renvoie `SERVFAIL` au lieu de retomber silencieusement sur un DNS en clair. Après l'échec de l'amont principal, elle fait une seule tentative d'urgence chiffrée via Alibaba DoH ; si celle-ci échoue aussi, elle renvoie encore `SERVFAIL`. Si les reconstructions automatiques de l'écoute locale échouent à répétition, le mode Fail-Safe remet le DNS système en automatique (DHCP) pour que le PC reste connecté. En cas d'urgence, utilisez **Rétablir le DNS automatique** ou **Revenir à DHCP (automatique)** dans **Paramètres DNS** ; la fenêtre de progression comporte aussi une entrée d'urgence.

### G. Cœur d'arrière-plan autonome et auto-réparation réseau

**Ce que vous pouvez faire :** une fois la redirection DNS locale activée, un cœur d'arrière-plan autonome reste résident et gère la redirection DNS locale, le routage intelligent, la vérification du proxy et la maintenance du DNS système ; la fenêtre n'est qu'une interface. Fermer la fenêtre, la masquer dans la zone de notification ou un plantage de l'interface n'arrête pas la redirection, et rouvrir l'application se reconnecte au cœur actif. Le cœur surveille l'activation / désactivation des cartes, les changements de DNS, la bascule Wi-Fi / Ethernet, la connexion ou déconnexion VPN, l'ajout de cartes virtuelles et le réveil après veille / hibernation ; il reconstruit l'écoute locale et resynchronise le DNS des cartes gérées si nécessaire. Si le cœur s'arrête anormalement alors que le DNS système pointe encore vers la redirection locale, un processus chien de garde tente de restaurer l'instantané DNS enregistré avant l'activation.

**Ce que cela apporte :** nul besoin de garder une fenêtre ouverte pour que la résolution DNS continue de fonctionner, et le PC ne perd pas Internet simplement parce que la redirection locale est morte après une veille ou un changement de réseau. L'utilisation des ressources ne dépend pas du nombre de pages web ouvertes.

**Précisions et limites :** le cœur d'arrière-plan ne traite que les requêtes DNS et ne relaie pas le trafic web ou des applications. Le cache local contient au maximum 512 entrées, avec un TTL borné entre 5 secondes et 10 minutes ; les journaux tournent à 512 Ko avec 2 sauvegardes, ce qui borne l'utilisation mémoire et disque dans la durée. Lorsque des cartes virtuelles Clash, VPN, Hyper-V, WSL ou autres sont détectées, DNS Shield émet seulement un avertissement et ne modifie jamais leur DNS.

### H. Protection optionnelle contre les fuites WebRTC du navigateur (désactivée par défaut)

**Ce que vous pouvez faire :** activer **Protection contre les fuites WebRTC du navigateur** en bas de la carte **Choix du DNS** sur l'accueil. Elle s'applique uniquement à **Chrome, Edge et Brave**. Redémarrez le navigateur après l'activation ; la désactivation restaure les stratégies d'origine du navigateur et supprime les règles de pare-feu ajoutées.

**Ce que cela apporte :** pour les navigateurs pris en charge, réduire l'exposition de votre vraie IP publique par WebRTC via des canaux UDP non proxifiés. Pour certaines versions d'Edge qui ignorent les stratégies du navigateur, des règles du Pare-feu Windows bloquent aussi l'UDP du navigateur et les ports STUN/TURN courants.

**Précisions et limites :** elle est désactivée par défaut ; activez-la seulement si vous en avez besoin. Pendant son activation, l'UDP direct du navigateur est restreint : certains appels audio/vidéo web, jeux en ligne ou pages utilisant STUN/TURN peuvent être affectés ; désactivez l'interrupteur pour rétablir le fonctionnement. Elle couvre seulement le comportement WebRTC de Chrome, Edge et Brave, pas Firefox ni les autres applications, et ne remplace ni un proxy ni un VPN, ni ne masque complètement l'IP publique.

### Utilisation quotidienne et mises à jour automatiques

- Les actions longues (activation, désactivation, test de vitesse, test de fuites, application de la configuration, protection WebRTC, démarrage au démarrage et mises à jour) affichent une fenêtre de progression avec étapes, animation, temps écoulé et entrée de récupération d'urgence.
- L'application compare sa version avec GitHub Releases au démarrage et sur clic manuel. Si une nouvelle version peut être installée automatiquement, elle est téléchargée, remplacée et redémarrée ; sinon une boîte de dialogue s'affiche et ouvre la page Releases.
- Cinq langues d'interface sont prises en charge : chinois simplifié, chinois traditionnel (Hong Kong), anglais, français et espagnol, avec mémorisation du choix.
- L'accueil reste centré sur quatre cartes d'état essentielles (chiffrement DNS, proxy DNS, DNS IPv6, test de fuites DNS) et l'interrupteur principal ; les paramètres avancés se trouvent dans **Informations avancées** et sur leurs propres pages.

## Ce que vérifie réellement le test de fuites DNS

Le test de fuites n'est pas un résultat unique : il examine trois niveaux :

1. **Configuration DNS locale :** le DNS des cartes physiques actives pointe-t-il vers le DNS chiffré choisi ou la redirection locale (`127.0.0.1`), le DoH natif de Windows est-il activé comme requis sans repli en clair, l'écoute DNS locale fonctionne-t-elle, et existe-t-il des cartes non gérées ou des réglages DNS non protégés ? Le DNS IPv6 est vérifié lorsque IPv6 est activé.
2. **Sortie réelle du résolveur récursif :** une requête de test affiche l'IP du résolveur récursif qui a réellement traité la requête, son appartenance, son réseau / sa région et sa conformité aux attentes. Cette IP est celle du résolveur, **pas l'IP publique de sortie de votre navigateur**.
3. **Comparaison des régions de sortie DNS et du proxy :** lorsqu'un proxy est utilisé, le test compare la région de sortie DNS avec la région de sortie actuelle du proxy / public. Une région différente signifie seulement que les régions de sortie diffèrent ; **ce n'est pas automatiquement une fuite DNS**, car anycast, CDN, la précision GeoIP ou les points de test peuvent influencer le résultat. Quand aucune conclusion n'est possible, l'état reste **Inconnu**.

DNS Shield n'exige pas que l'utilisateur ordinaire déploie son propre service DNS faisant autorité, et n'affiche jamais « Inconnu » du seul fait qu'un tel service n'est pas déployé. À noter : le test ne couvre que le chemin de résolution du système ; un DoH / DoT configuré dans un navigateur ou une application, un DNS interne de VPN ou des résolveurs codés en dur échappent à sa vue.

## Ce que DNS Shield n'est pas

- **Pas un VPN ni un proxy pour tout le trafic.** DNS Shield ne transporte pas le trafic web, applicatif ou de jeu, ne modifie pas votre IP publique et ne contourne pas les restrictions d'accès réseau.
- **Pas un chiffrement des pages web.** DoH chiffre uniquement la recherche de domaine entre votre PC et le fournisseur DNS ; celui-ci voit encore les domaines consultés, et le site cible comme le chemin réseau voient encore votre connexion.
- **Ne masque pas votre IP publique.** Avec le DoH natif comme avec la redirection locale, les sites voient toujours votre IP publique de sortie actuelle.
- **Ne garantit pas la couverture de tous les programmes.** Le DNS sécurisé d'un navigateur, un VPN ou le DNS chiffré intégré d'une application peuvent contourner le DNS système selon leurs réglages.
- **La protection WebRTC n'est pas un masquage complet de l'IP.** C'est une aide optionnelle limitée à Chrome, Edge et Brave, pas un VPN, un proxy ou une solution anti-fuite globale.
- **Aucune garantie absolue de zéro fuite.** DNS Shield vise à rendre le DNS chiffré utilisable, vérifiable et récupérable tout en réduisant les risques de repli silencieux et de mauvaise configuration ; la sécurité réelle dépend aussi de votre réseau, de votre logiciel proxy et de l'état du système.

## Téléchargement et prise en main rapide

Téléchargez la dernière version depuis [GitHub Releases](https://github.com/woosphinx/DNS-Shield/releases/latest). La version stable actuelle est **v1.3.4**.

### Configuration requise

- **Windows 11** (21H2 / Build 22000 ou ultérieur) : prend en charge toutes les fonctions, y compris le DNS chiffré natif de Windows.
- **Windows 10** : ne prend pas en charge le DNS chiffré natif de Windows ; la redirection DNS locale, le routage intelligent, les tests de vitesse, les tests de fuites, la protection WebRTC et la récupération restent disponibles.
- **WebView2 Runtime** : généralement inclus dans Windows 11 ; installable depuis Microsoft sur les anciens systèmes.
- **Droits administrateur** : requis pour modifier le DNS système, activer le démarrage au démarrage et activer la protection WebRTC.
- Après téléchargement, `DNSShield.exe` et `WebView2Loader.dll` doivent se trouver dans le même dossier ; cliquez droit sur `DNSShield.exe` et exécutez en tant qu'administrateur.

### Premiers pas

1. Décompressez l'archive Release (ou téléchargez séparément `DNSShield.exe` et `WebView2Loader.dll` dans un même dossier), puis exécutez en tant qu'administrateur.
2. Au premier lancement, consultez l'état et les avis de l'accueil. Lancez d'abord **Test de vitesse** pour voir quels fournisseurs DNS sont joignables et leur latence.
3. Choisissez un fournisseur dans **Paramètres DNS**, ou configurez les DNS national / international dans **Choix du DNS** sur l'accueil. Si vous avez besoin de la redirection locale ou disposez déjà d'un proxy local, configurez d'abord le proxy HTTP / SOCKS5 ou le proxy transparent / TUN dans **Proxy et diagnostic**.
4. Revenez à l'accueil et activez l'interrupteur principal dans la zone de contrôle principale. En redirection locale, attendez la fin de l'application de la configuration.
5. Lancez un **Test de fuites**. Suivez les conseils pour chaque élément en **Avertissement** ou **Échec** ; **Inconnu** signifie que la vérification n'a pas pu aboutir sur le moment, réessayez plus tard.
6. Pour la protection WebRTC du navigateur, activez son interrupteur sur l'accueil et redémarrez Chrome / Edge / Brave. Elle est désactivée par défaut.
7. Pour démarrer silencieusement dans la zone de notification à l'ouverture de session, activez **Démarrer au démarrage** dans **Paramètres DNS** (utilise une tâche planifiée Windows nommée `DNSShield`).

### Fermer, quitter et récupérer

- Cliquer sur le bouton de fermeture de la fenêtre la masque seulement dans la zone de notification ; le cœur d'arrière-plan et la redirection DNS locale continuent de fonctionner. Seul **Quitter** depuis le menu de la zone de notification arrête le cœur, restaure le DNS d'origine et quitte.
- Si vous n'avez plus Internet, cliquez sur **Revenir à DHCP (automatique)** dans **Paramètres DNS** pour rétablir d'abord la connectivité, ou sur **Rétablir le DNS automatique** pour restaurer l'instantané DNS enregistré avant l'activation ; pendant une opération longue, utilisez l'entrée de récupération d'urgence de la fenêtre de progression.
- Si l'application ne peut pas être ouverte ou s'est déjà arrêtée alors que le DNS de la carte pointe encore vers `127.0.0.1`, ouvrez dans Windows **Réseau et Internet → carte active → Attribution du serveur DNS** et remettez-la en automatique (DHCP), ou saisissez manuellement un serveur DNS valide.
- Pour les étapes illustrées, consultez le **[Guide d’utilisation](docs/GUIDE.fr.md)** ; autres langues : [繁體中文（香港）](docs/GUIDE.zh-TW.md), [简体中文](docs/GUIDE.md), [English](docs/GUIDE.en.md), [Español](docs/GUIDE.es.md).

## Confidentialité

DNS Shield **n'a pas de serveur d'arrière-plan exploité par l'auteur et n'intègre aucun SDK de télémétrie, d'analyse ou de publicité**. La configuration, l'état et les journaux sont stockés localement dans `%APPDATA%\DnsShield` (modifiable avec `--data-dir` ou la variable d'environnement `DNSSHIELD_DATA_DIR`), notamment `state.json`, `runtime.json` et `logs\dnsshield.log`. Les journaux tournent à 512 Ko avec 2 sauvegardes. La sauvegarde des stratégies et règles de pare-feu d'origine de la protection WebRTC se trouve dans `webrtc_guard_backup.json` dans le même dossier.

Pour assurer ses fonctions, l'application effectue les requêtes réseau suivantes :

- **Requêtes DNS :** envoyées au fournisseur DNS amont que vous choisissez. En routage intelligent, les requêtes de domaines nationaux vont à l'amont national et celles de domaines étrangers passent par la route proxy configurée vers l'amont étranger. Le fournisseur amont peut voir les domaines consultés.
- **Mises à jour automatiques et vérification de version :** accès à l'API GitHub (`api.github.com/repos/woosphinx/DNS-Shield/releases/latest`) et téléchargement éventuel des fichiers de version depuis GitHub, en utilisant le proxy de l'application, de l'environnement ou du système s'il est configuré. Les vérifications automatiques peuvent être désactivées avec `DNSSHIELD_UPDATE_DISABLE=1`.
- **Mises à jour des règles de routage :** récupération des ressources `v2ray-rules-dat` et `geoip` de Loyalsoldier depuis `raw.githubusercontent.com`, `cdn.jsdelivr.net` ou `github.com`, avec cache dans le dossier de données local.
- **Détection de région et de sortie :** la détection de région peut contacter `ip-api.com` (HTTP 80), `api.ip.sb`, `ipwho.is` et `myip.ipip.net`. Le test de sortie DNS interroge `whoami.akamai.net` et récupère une sortie de référence via `1.1.1.1/cdn-cgi/trace`. Le diagnostic et le test de vitesse envoient des requêtes de sondage à l'amont actuel ainsi qu'à Alibaba / Cloudflare DoH (requête fixe `example.com`).
- **Service de contrôle local :** écoute uniquement sur un port aléatoire de `127.0.0.1`, utilise un jeton à usage unique (en-tête / cookie) et vérifie Host / Origin, en refusant les pages web externes.

En dehors de ces requêtes nécessaires, DNS Shield ne téléverse ni votre configuration ni vos historiques d'utilisation.

## FAQ

**Quelle différence avec le DNS sécurisé du navigateur ?**  
Le DNS sécurisé du navigateur n'affecte que la résolution de ce navigateur ; DNS Shield configure le DNS système de Windows. Un navigateur avec son propre DNS sécurisé, un VPN ou un résolveur intégré peuvent toujours contourner les réglages système, et DNS Shield ne peut ni voir ni forcer ces chemins.

**Comment utiliser Cloudflare / Google ou un autre DNS étranger en Chine continentale ?**  
Configurez généralement un proxy local HTTP / SOCKS5 ou un proxy transparent / TUN dans **Proxy et diagnostic**, puis activez la redirection DNS locale (ou utilisez le mode DNS unique avec un fournisseur étranger). Alibaba AliDNS, Tencent DNSPod, 360 Secure DNS, OneDNS et AdGuard Private fonctionnent généralement directement avec le DoH natif de Windows.

**L'IP du résolveur récursif affichée dans le test de fuites est-elle mon IP publique ?**  
Non. C'est l'IP source utilisée par le résolveur DNS pour joindre un domaine d'écho, qui indique quel résolveur a traité la requête. L'IP publique de sortie du navigateur est une autre adresse.

**Pourquoi aucun élément IPv6 n'apparaît-il lorsque IPv6 est désactivé ?**  
Parce que la résolution IPv6 n'est pas concernée : DNS Shield ne génère aucun élément IPv6 et ne crée ni avertissement ni « Inconnu » pour celui-ci.

**L'arrière-plan continue-t-il de fonctionner après la fermeture de la fenêtre ? Comment vraiment quitter ?**  
Oui. Fermer la fenêtre ne fait que masquer l'interface ; le cœur d'arrière-plan continue d'assurer la redirection DNS locale et la maintenance du DNS système. Pour arrêter le cœur et restaurer le DNS d'origine, utilisez **Quitter DNS Shield** dans le menu de la zone de notification ou dans l'interface.

**Que se passe-t-il si le proxy se déconnecte ?**  
La redirection locale ne bascule pas silencieusement sur le DNS en clair du fournisseur d'accès. En cas d'échec de l'amont étranger, elle fait au plus une tentative d'urgence chiffrée directe via Alibaba DoH ; si elle échoue aussi, elle renvoie `SERVFAIL` et les pages signalent un échec de résolution. Rétablissez la connexion du proxy ou désactivez la redirection locale pour récupérer.

**Que faire si je n'ai plus Internet après l'activation ?**  
Dans **Paramètres DNS**, cliquez d'abord sur **Revenir à DHCP (automatique)** : cela remet le DNS système en automatique en priorité pour rétablir la connexion. Vous pouvez aussi cliquer sur **Rétablir le DNS automatique** pour restaurer l'instantané d'origine une fois la cause connue. Si l'application ne s'ouvre pas, remettez le DNS de la carte active en automatique dans les paramètres réseau de Windows.

**Quel impact a la protection WebRTC ?**  
Elle est désactivée par défaut, s'applique uniquement à Chrome, Edge et Brave et nécessite un redémarrage du navigateur. Pendant son activation, l'UDP direct du navigateur et les ports STUN/TURN courants sont restreints, ce qui peut affecter certains appels audio/vidéo web ; en cas de problème, désactivez l'interrupteur et redémarrez le navigateur.

## Compiler depuis les sources

Prérequis : Rust (chaîne `x86_64-pc-windows-gnu`) et MinGW-w64 (pour `windres` et l'éditeur de liens).

```powershell
git clone https://github.com/woosphinx/DNS-Shield.git
cd DNS-Shield
cargo build --release
```

Les produits se trouvent dans `target\release\` : `DNSShield.exe` et `WebView2Loader.dll` (le script de build copie automatiquement la DLL ; conservez les deux dans le même dossier lors de la distribution). Voir [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) pour l'architecture, les modules, les options CLI et les notes d'implémentation, et [docs/AUTOMATION_TESTS.md](docs/AUTOMATION_TESTS.md) pour la matrice de tests automatisés.

Ce projet est publié sous [MIT License](LICENSE).

## Historique des versions

| Version | Points clés |
| --- | --- |
| **v1.3.4** | Au démarrage ou lors d'un changement de réseau, vérifie d'abord que le proxy local ou transparent configuré est prêt avant de prendre le DNS en charge avec `127.0.0.1` ; tant que le proxy n'est pas prêt, garde le DHCP et affiche « En attente du proxy local », puis rétablit automatiquement le DNS fractionné dès qu'il est disponible ; le contrôle de santé DNS local exige désormais deux échecs consécutifs avant de reconstruire ; correction des scripts PowerShell dépassant la limite de longueur de ligne de commande qui empêchaient la réinitialisation automatique du DNS. |
| **v1.3.3** | Détection automatique des portails captifs (hôtel / aéroport / Wi-Fi public), retour temporaire au DHCP avec affichage « En attente de connexion réseau », puis réactivation automatique de la redirection DNS locale après connexion ou rétablissement du réseau ; délai d'attente du cœur au démarrage automatique porté de 20 à 90 secondes pour éviter la fermeture prématurée de l'interface à l'ouverture de session. |
| **v1.3.2** | Les animations permanentes de l'accueil ne sont jouées que pendant une opération ; le rendu et l'interrogation de l'interface sont suspendus lorsque la fenêtre est masquée ou réduite, puis actualisés immédiatement à la réouverture ; la redirection DNS d'arrière-plan n'est pas affectée ; documentation multilingue synchronisée. |
| **v1.3.1** | La redirection DNS locale passe dans un cœur d'arrière-plan autonome : fermer la fenêtre ou quitter l'interface n'interrompt plus le DNS ; après une veille / hibernation, l'écoute locale est testée et reconstruite automatiquement ; après des échecs répétés, le mode Fail-Safe remet le DNS en automatique ; distinction claire entre fermer la fenêtre et quitter explicitement. |
| **v1.3.0** | Test de fuites DNS refondu en « configuration locale + sortie DNS » ; protection DNS IPv6 et surveillance dynamique des cartes renforcées ; Fail Closed et récupération d'urgence ; protection optionnelle contre les fuites WebRTC du navigateur (désactivée par défaut) ; choix du DNS sur l'accueil et mode DNS unique ; les domaines inconnus privilégient l'étranger par défaut. |

Pour les notes complètes, voir [GitHub Releases](https://github.com/woosphinx/DNS-Shield/releases). Les fichiers par version sont conservés dans le dépôt : [v1.3.4](RELEASE_NOTES_v1.3.4.md), [v1.3.3](RELEASE_NOTES_v1.3.3.md), [v1.3.2](RELEASE_NOTES_v1.3.2.md), [v1.3.1](RELEASE_NOTES_v1.3.1.md), [v1.3.0](RELEASE_NOTES_v1.3.0.md). Les prochaines évolutions fonctionnelles incrémenteront le numéro de version mineure.