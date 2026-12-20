# DNS Shield v1.3.2 — Guide d’utilisation

[简体中文](GUIDE.md) | [繁體中文（香港）](GUIDE.zh-TW.md) | [English](GUIDE.en.md) | **Français** | [Español](GUIDE.es.md)

[Retour au README](../README.fr.md)

Ce guide suit l’ordre d’utilisation de l’application. Chaque fonction indique où se trouve le contrôle, quoi cliquer, ce qui doit s’afficher et comment récupérer en cas de problème. Les captures proviennent de l’interface réelle v1.3.2 ; les noms de réseaux et les adresses IP ont été masqués.

---

## 1. Installation et lancement

### Configuration requise

| Élément | Détails |
| --- | --- |
| Windows | Windows 11 (21H2 / Build 22000 ou ultérieur) prend en charge toutes les fonctions. Windows 10 ne dispose pas du DNS chiffré système et l’indique clairement ; le transfert DNS local, le test de vitesse, le diagnostic et la restauration restent disponibles |
| Environnement | WebView2 Runtime (généralement inclus avec Windows 11) |
| Autorisation | Les droits administrateur sont requis pour modifier le DNS système et activer la protection WebRTC du navigateur |

### Étapes de lancement

1. Téléchargez `DNSShield-v1.3.2-windows-x64.zip` depuis GitHub Releases et décompressez-le.
2. Vérifiez que `DNSShield.exe` et `WebView2Loader.dll` se trouvent dans le **même dossier** ; sans la DLL, l’application ne démarre pas.
3. Faites un clic droit sur `DNSShield.exe` puis choisissez **Exécuter en tant qu’administrateur**.
4. La fenêtre principale s’ouvre. Fermer la fenêtre ne ferme que l’interface ; le cœur d’arrière-plan continue la redirection DNS locale et la protection du DNS système.
5. Pour le premier lancement, suivez les trois étapes ci-dessous.

![Vue d’ensemble de l’accueil](screenshots/01-home.png)

> La barre latérale gauche contient **Accueil, Paramètres DNS, Test de vitesse, Test de fuites, Proxy et diagnostic, Guide d’utilisation**. En haut à droite : langue, réseau actuel, recherche de mises à jour, actualisation et **Test de vitesse**.

> **Cœur d’arrière-plan et interface :** un cœur autonome gère la redirection DNS locale, le routage intelligent, la vérification du proxy et le DNS système. Fermer la fenêtre ou un plantage de l’interface n’arrête pas le DNS ; rouvrir l’application se reconnecte automatiquement. Seul Quitter dans le menu de la zone de notification ou l’interface arrête le cœur et restaure le DNS d’origine. Après une veille / hibernation, le cœur teste et reconstruit le DNS local ; après plusieurs échecs, le mode Fail-Safe restaure le DNS automatique pour éviter que la carte reste sur 127.0.0.1.

---

## 2. Prise en main en trois étapes

### Étape 1 : lancer un test de vitesse

1. Cliquez sur **Test de vitesse** en haut à droite ou dans la barre latérale.
2. Attendez que les 10 fournisseurs DNS soient testés ; chaque nœud est testé deux fois et le meilleur résultat est conservé.
3. La carte du haut affiche le fournisseur recommandé pour le réseau actuel. Cliquez sur **Activer le nœud le plus rapide** pour l’utiliser, ou consultez d’abord le classement des latences.

![Test de vitesse](screenshots/02-speed.png)

### Étape 2 : activer l’interrupteur principal sur l’accueil

1. Revenez sur **Accueil** et repérez la carte **Contrôle principal** en haut.
2. Cliquez sur l’**interrupteur DNS chiffré** à droite et attendez la fin de la fenêtre de progression.
3. Une fois **Activé** affiché, les quatre cartes d’état indiquent le chiffrement DNS, le proxy DNS, l’IPv6 DNS et le résultat du test de fuites.
4. Si un proxy et le routage intelligent sont déjà configurés, l’accueil affiche **Routage intelligent activé**. Vous pouvez changer directement le DNS national et international dans la carte **Choix du DNS**.

![Choix du DNS et WebRTC sur l’accueil](screenshots/10-home-dns-panel.png)

### Étape 3 : lancer un test de fuites

1. Cliquez sur **Test de fuites** dans la barre latérale, ou sur **Démarrer le test / Retester** dans la carte d’état de l’accueil.
2. Si **Aucune fuite DNS détectée** s’affiche, la configuration locale et la sortie DNS sont conformes.
3. En cas d’avertissement ou d’échec, suivez le conseil affiché sous l’élément concerné. Si l’IPv6 n’est pas activé, **IPv6 DNS : Désactivé** est normal et ne demande aucune action.

![Test de fuites réussi](screenshots/03-leak.png)

---

## 3. Les contrôles de l’accueil

### 3.1 Contrôle principal et interrupteur maître

- Le centre de la carte affiche la conclusion actuelle : **Routage intelligent activé**, **DNS chiffré activé**, **Protection défaillante**, etc.
- L’**interrupteur DNS chiffré** à droite est l’interrupteur principal. L’activer applique le DNS choisi ; le désactiver restaure les paramètres DNS d’origine.
- Chaque activation, désactivation ou commutation ouvre une fenêtre de progression détaillant les étapes. Si le réseau reste inaccessible, cette fenêtre propose aussi une restauration d’urgence.

### 3.2 Choix du DNS : routage intelligent (national + international)

- La carte s’intitule **Choix du DNS** et utilise par défaut le mode **Routage intelligent**.
- **DNS national** à gauche : les domaines nationaux passent directement par ce fournisseur, par défaut Alibaba AliDNS. Vous pouvez choisir Tencent DNSPod, 360 Secure DNS, OneDNS ou AdGuard Private.
- **DNS international** à droite : les domaines étrangers passent par le proxy local vers ce fournisseur, par exemple Cloudflare, Google Public DNS ou Quad9.
- Modifier une liste pendant que le routage intelligent fonctionne réapplique immédiatement la configuration ; s’il ne fonctionne pas, le choix est enregistré et s’appliquera à la prochaine activation.
- Le texte **Domaines inconnus : Étranger d'abord** en bas indique la politique actuelle. Pour la modifier, allez dans **Transfert DNS local** de **Proxy et diagnostic** (section 6).

### 3.3 Mode DNS unique : Ne pas utiliser le routage intelligent

1. Cliquez sur **Ne pas utiliser le routage intelligent** en haut à droite de la carte **Choix du DNS**.
2. La carte passe en **Mode DNS unique** avec une seule liste **DNS unique**.
3. Choisissez un fournisseur : tous les domaines passent par lui, sans séparation national/international.
   - Un DNS national (AliDNS, DNSPod…) est utilisé comme DNS chiffré système.
   - Un DNS international (Cloudflare, Google…) nécessite un proxy configuré ; sinon une fenêtre vous invite à ouvrir **Proxy et diagnostic**.
4. Cliquez sur **Utiliser le routage intelligent** en haut à droite pour revenir au routage.

> Vous pouvez aussi ouvrir **Proxy et diagnostic → Transfert DNS local**, choisir **Monter en amont unique (étranger seulement)** comme **Mode de transfert**, puis cliquer sur **Appliquer le routage**. Cette option ne liste que les fournisseurs étrangers.

### 3.4 Protection contre les fuites WebRTC du navigateur

- L’interrupteur se trouve en bas de la carte **Choix du DNS** : **Protection contre les fuites WebRTC du navigateur**.
- Il est **désactivé par défaut**. Activez-le seulement si nécessaire. Il s’applique à **Chrome, Edge et Brave**.
- Redémarrez le navigateur après l’activation ou la désactivation. La désactivation restaure les stratégies d’origine et supprime les règles du pare-feu.
- Lorsqu’il est actif, l’UDP direct du navigateur est restreint ; certains appels audio/vidéo web peuvent être affectés. Désactivez-le si un appel ne fonctionne pas correctement.
- Il empêche seulement WebRTC d’exposer votre IP publique hors proxy ; il ne remplace ni un proxy ni un VPN.

### 3.5 Les quatre cartes d’état et les informations avancées

| Carte | État normal | Signification |
| --- | --- | --- |
| Chiffrement DNS | Protégé | Les requêtes actuelles utilisent un DNS chiffré |
| Proxy DNS | Vérifié / Aucun proxy | Le chemin du proxy est-il confirmé |
| IPv6 DNS | Désactivé / Protégé | Affiche **Désactivé** si IPv6 n’est pas actif ; ce n’est pas une erreur |
| Test de fuites DNS | Passer | Résultat du dernier test de fuites |

Cliquez sur **Informations avancées** pour afficher le serveur amont actuel, les résolveurs réels, le chemin de requête, la sortie proxy, IPv4/IPv6 et les cartes non gérées.

---

## 4. Page Paramètres DNS

![Paramètres DNS](screenshots/06-dns-settings.png)

### 4.1 DNS chiffré au niveau système

1. Cliquez sur **Paramètres DNS** dans la barre latérale.
2. Le haut de la page affiche le DNS actuel, le fournisseur amont, la protection multi-cartes et l’interrupteur principal.
3. Descendez jusqu’à **Choisir un fournisseur DNS**. Filtrez avec **Tous 10 / National 5 / Étranger 5** et triez avec **Par défaut / Latence d’abord**.
4. Cliquez sur **Activer** en bas à droite d’une carte de fournisseur. L’application l’applique au DNS système et lance automatiquement un test de fuites.
5. Si le transfert DNS local fonctionne déjà, cliquez sur **Gérer le transfert local** pour ouvrir **Proxy et diagnostic**.

![Fournisseurs DNS](screenshots/07-providers.png)

> En Chine continentale, AliDNS, DNSPod, 360 Secure DNS, OneDNS et AdGuard Private sont utilisables directement comme DNS chiffré système. Les fournisseurs étrangers comme Cloudflare et Google nécessitent généralement un proxy local ou transparent puis **Transfert DNS local**. L’application détecte votre région et affiche une invite.

### 4.2 Démarrer au démarrage

1. Dans **Paramètres DNS**, descendez jusqu’à la carte **Démarrer**.
2. Cliquez sur **Activer le démarrage** : à chaque ouverture de session Windows, DNS Shield démarre discrètement dans la zone de notification.
3. Cliquez sur **Désactiver le démarrage** pour ne plus le lancer automatiquement.
4. Cette fonction utilise le Planificateur de tâches Windows et fonctionne sous Windows 10 comme sous Windows 11.

![Démarrage automatique](screenshots/11-autostart.png)

### 4.3 Rétablir le DNS automatique si vous n’avez plus Internet

En haut de **Paramètres DNS** et dans la carte **Pas de connexion ? & Connexion aux Wi-Fi publics**, deux boutons de restauration sont disponibles :

- **Rétablir le DNS automatique** : restaure le DNS d’origine et les paramètres DNS chiffrés système enregistrés avant l’activation.
- **Revenir à DHCP (automatique)** : remet immédiatement le DNS des cartes en automatique, avec la priorité maximale pour retrouver la connexion.

Si la page de connexion d’un Wi-Fi d’hôtel, d’aéroport ou d’université ne s’ouvre pas, cliquez d’abord sur l’un de ces boutons, connectez-vous, vérifiez qu’Internet fonctionne, puis réactivez le DNS chiffré.

---

## 5. Page Test de vitesse

![Classement des latences](screenshots/09-speed-ranking.png)

1. Cliquez sur **Test de vitesse** en haut à droite ou dans la barre latérale.
2. La carte du haut montre le fournisseur le plus rapide et sa latence ; cliquez sur **Activer le nœud le plus rapide**.
3. **Environnement du test** affiche l’heure, la carte réseau, le DNS actuel, la route de test et le nombre de nœuds disponibles.
4. **Classement des latences** trie du plus rapide au plus lent, les nœuds injoignables en dernier. Chaque ligne propose **Activer**.
5. Si le proxy ou la route réseau change, les anciens résultats sont effacés : relancez le test.
6. Choisir manuellement un fournisseur sans données de vitesse affiche un avertissement indiquant qu’aucune donnée n’est disponible.

---

## 6. Proxy et diagnostic : transfert DNS local et routage intelligent

Cette page sert à envoyer les domaines nationaux vers un DNS national et les domaines étrangers vers un DNS étranger, ou à transférer le DNS sur cette machine.

### 6.1 Configurer d’abord le mode de connexion

![Proxy et mode de connexion](screenshots/04-proxy.png)

1. Cliquez sur **Proxy et diagnostic** dans la barre latérale.
2. Sous **Proxy / mode de connexion**, choisissez :
   - **Proxy HTTP / SOCKS5 local** : type (HTTP ou SOCKS5), hôte (ex. `127.0.0.1`), port (ex. `7890`) et identifiants si nécessaire ; enregistrez.
   - **Proxy transparent / TUN** : aucun port à saisir. Après enregistrement, l’application vérifie si le trafic DNS étranger passe réellement par TUN ; sinon, les connexions DNS étrangères directes sont bloquées.
3. Utilisez **Tester la connexion** ou **Scanner le proxy local** pour confirmer que le proxy fonctionne.
4. Pendant que le transfert DNS local fonctionne, les paramètres proxy sont verrouillés. Pour les modifier, cliquez d’abord sur **Fermer et restaurer le DNS d’origine** dans **Transfert DNS local**, modifiez le proxy, puis réactivez.

### 6.2 Activer le transfert DNS local / le routage intelligent

![Transfert DNS local](screenshots/08-local-dns.png)

1. Sur la même page, descendez jusqu’à la carte **Transfert DNS local**.
2. Vérifiez **État d’exécution** et **Adresse d’écoute** : `127.0.0.1:53 / [::1]:53`.
3. Dans la zone de configuration en bas de la carte (voir ci-dessous), réglez :
   - **Mode de transfert** : **Routage intelligent (national + étranger)** ou **Monter en amont unique (étranger seulement)**.
   - **Amont national (direct)** : un DoH national comme Alibaba AliDNS.
   - **Amont étranger (via proxy)** : un DoH étranger comme Google Public DNS ou Cloudflare.
   - **Politique des domaines inconnus** : par défaut **Étranger d’abord (aller directement à l’étranger)**. Options : **National d’abord (demander d’abord le national, passer à l’étranger si l’IP n’est pas en Chine continentale)** ou **Confidentialité d’abord (jamais vers le DNS national ; échec si l’étranger échoue)**.
4. Cliquez sur **Activer le routage intelligent** (ou **Appliquer le routage** s’il est déjà actif) et attendez la fin de la progression.
5. L’application vérifie d’abord l’amont national et le proxy, puis pointe le DNS système vers le transfert local. L’accueil affiche ensuite **Routage intelligent activé**.

![Configuration du transfert DNS local](screenshots/13-local-dns-config.png)

### 6.3 Détails d’exécution et mise à jour des règles

![Détails du transfert DNS local](screenshots/12-local-dns-more.png)

- La carte affiche le mode de transfert, les amonts national/étranger, la politique des domaines inconnus, la répartition des requêtes, la route, le nombre de requêtes transférées, la dernière latence et la dernière erreur.
- Les règles proviennent des listes de domaines Loyalsoldier et de la base GeoIP Chine. L’application vérifie les mises à jour au démarrage ; vous pouvez aussi cliquer sur **Mettre à jour les règles de routage**.
- **Redémarrer** relance le service DNS local ; **Fermer et restaurer le DNS d’origine** arrête le transfert et restaure le DNS système.

### 6.4 Basculer directement depuis l’accueil

Quand le routage intelligent fonctionne, inutile d’ouvrir cette page : la carte **Choix du DNS** de l’accueil permet de changer directement les DNS national et international, et **Ne pas utiliser le routage intelligent** en haut à droite passe en mode DNS unique.

---

## 7. Lire le test de fuites DNS

![Résultat du test de fuites](screenshots/03-leak.png)

1. Cliquez sur **Test de fuites** dans la barre latérale. Le haut de la page donne la conclusion : normal, avertissement, échec ou impossible à confirmer.
2. Cliquez sur **Retester** pour relancer manuellement ; l’application teste aussi automatiquement après activation, commutation ou restauration du DNS.
3. Les résultats sont séparés en configuration locale et sortie DNS :
   - **Configuration locale** : DNS IPv4 des cartes actives (et IPv6 si IPv6 est activé), DoH natif Windows, AllowFallbackToUdp, écoute DNS locale, cartes non gérées et DNS non protégé.
   - **Sortie DNS** : fournisseur amont, IP réelle du résolveur récursif et son réseau/région, et cohérence entre la région de sortie DNS et celle du proxy.
4. Chaque élément a quatre états : **Sûr / Avertissement / Échec / Inconnu**.
   - **Sûr** : vérification réussie.
   - **Avertissement** : configuration fragile ou contournement possible ; suivez le conseil.
   - **Échec** : fuite avérée ou protection inactive ; réappliquez ou restaurez.
   - **Inconnu** : la vérification n’a pas pu aboutir dans cet environnement. Inconnu ne prouve pas la sécurité, mais n’est pas non plus un motif de panique.
5. Si IPv6 n’est pas activé, aucune vérification IPv6 n’est créée et aucun avertissement/inconnu IPv6 n’apparaît.
6. L’**IP réelle du résolveur récursif** est l’IP source vue lorsque le résolveur interroge le domaine d’écho ; ce n’est **pas votre IP publique de sortie**.

---

## 8. Activer la protection contre les fuites WebRTC

1. Ouvrez **Accueil**.
2. Repérez **Protection contre les fuites WebRTC du navigateur** sous la carte **Choix du DNS**.
3. Activez l’interrupteur : l’interface indique qu’il s’applique à Chrome, Edge et Brave et prend effet après redémarrage du navigateur.
4. Fermez complètement puis rouvrez Chrome, Edge ou Brave, puis refaites un test WebRTC.
5. Désactivez-le si inutile : stratégies du navigateur et règles du pare-feu sont restaurées. En cas de problème lors d’un appel vidéo web, désactivez-le d’abord.

---

## 9. Mises à jour, langue et fermeture

### Rechercher des mises à jour

- L’application compare sa version à GitHub Releases au démarrage.
- **Rechercher des mises à jour** se trouve en bas de la barre latérale ; le bouton flèche circulaire en haut à droite permet aussi une vérification manuelle.
- Si une nouvelle version est trouvée, l’application propose de l’installer : téléchargement, remplacement et redémarrage automatiques si possible ; sinon elle ouvre la page Releases pour un téléchargement manuel.

### Changer la langue de l’interface

- Cliquez sur le bouton de langue en haut à droite : 简体中文, 繁體中文（香港）, English, Français, Español.
- Votre choix est mémorisé au prochain lancement.

### Fermer la fenêtre et quitter

- Fermer la fenêtre la masque simplement dans la zone de notification ; la protection DNS continue.
- Un clic droit sur l’icône de notification permet de changer de fournisseur, tester la vitesse, ouvrir la fenêtre, restaurer le DNS automatique ou quitter.
- Quitter normalement, la récupération par le chien de garde après un plantage ou une mise à jour restaure le DNS d’origine à partir de l’instantané enregistré. Si le DNS système pointe encore vers `127.0.0.1` et que les pages ne s’ouvrent pas, ouvrez **Paramètres DNS** et cliquez sur **Rétablir le DNS automatique** ou **Revenir à DHCP (automatique)**.

---

## 10. FAQ et dépannage

**Q : Je n’ai plus Internet après l’activation.**  
Ouvrez **Paramètres DNS** et cliquez sur **Revenir à DHCP (automatique)** ou **Rétablir le DNS automatique**. Si une opération longue est en cours, la fenêtre de progression contient aussi un bouton de restauration d’urgence. Vérifiez la connexion puis reconfigurez.

**Q : Cloudflare / Google échoue en connexion directe en Chine continentale.**  
C’est une restriction du réseau, pas une panne de DNS Shield. Configurez un proxy HTTP/SOCKS5 local ou un proxy transparent/TUN dans **Proxy et diagnostic**, puis activez le transfert DNS local avec un amont étranger. Les DNS nationaux fonctionnent directement en DNS chiffré système.

**Q : Le transfert DNS local échoue car le port 53 est occupé.**  
Un autre logiciel DNS utilise déjà le port 53. Fermez-le, ou utilisez le DNS chiffré système dans **Proxy et diagnostic**.

**Q : IPv6 n’est pas activé, pourquoi l’accueil affiche « IPv6 DNS Désactivé » ?**  
C’est normal, pas une erreur. Sans IPv6, aucune vérification IPv6 ni aucun élément de fuite IPv6 n’est généré.

**Q : Pourquoi certains éléments sont « Inconnu » ?**  
En mode démo, hors ligne ou quand certaines sondes n’aboutissent pas, la vérification est impossible. Inconnu signifie « impossible à confirmer cette fois », pas « vous fuyez ». Cliquez plus tard sur **Retester**.

**Q : Pourquoi je ne peux pas modifier les paramètres du proxy ?**  
Pendant le transfert DNS local, les paramètres proxy sont verrouillés pour éviter une coupure accidentelle. Cliquez sur **Fermer et restaurer le DNS d’origine** dans **Transfert DNS local**, modifiez le proxy, puis réactivez.

**Q : Les appels vidéo web posent problème après activation de WebRTC.**  
La protection restreint l’UDP direct du navigateur et peut affecter certains appels audio/vidéo. Désactivez **Protection contre les fuites WebRTC du navigateur** sur l’accueil et redémarrez le navigateur.

**Q : Quel est le rapport avec un logiciel proxy ou un VPN ?**  
DNS Shield gère uniquement le chiffrement des requêtes DNS et leur répartition par règle. Il ne proxyfie pas le trafic web et ne masque pas votre IP publique. Le mode TUN d’un proxy peut transporter tout le trafic, mais les requêtes DNS doivent encore être vérifiées comme utilisant un amont chiffré. Cette application ne remplace ni un proxy ni un VPN.