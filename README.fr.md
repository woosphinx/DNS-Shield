# DNS Shield — DNS chiffré (DoH) et détection de fuites DNS pour Windows 11

[简体中文](README.md) | [English](README.en.md) | **Français** | [Español](README.es.md) | [繁體中文（香港）](README.zh-TW.md)

**Empêchez votre FAI et les Wi-Fi publics de voir où vous naviguez. Un seul interrupteur chiffre les requêtes DNS de tout votre PC.**

![Fenêtre principale de DNS Shield](docs/screenshots/01-home.png)

---

## À quoi ça sert

DNS Shield comble la dernière pièce manquante de votre protection de la vie privée : **les fuites DNS**.

Il répond concrètement à ces questions :

- **Comment activer le DNS chiffré (DoH) sous Windows 11 ?** L'option est cachée au fond des paramètres, et chaque fournisseur fournit une adresse différente.
- **Tester une fuite DNS :** vous avez activé le DNS chiffré ou un VPN, mais vos requêtes sortent-elles encore par une autre carte réseau, votre FAI ou votre box ?
- **Vous utilisez Clash Verge ou v2rayN, et pourtant le DNS fuit ?** Comment faire passer aussi les requêtes système de Windows par votre proxy et un résolveur chiffré à l'étranger ?
- **Détournement DNS par le FAI, empoisonnement DNS, publicités injectées dans les pages :** comment chiffrer et authentifier la résolution de noms ?
- **Quel DNS public choisir, et lequel est le plus rapide ?** AliDNS, Tencent DNSPod, 360, Google ou Cloudflare ?
- **Le DNS chiffré vous coupe Internet ou bloque la page de connexion d'un Wi-Fi d'hôtel :** comment revenir en un clic à la configuration d'origine ?

À chaque site ouvert, chaque vidéo, chaque message, votre PC commence par une étape invisible : traduire un nom de domaine comme `example.com` en adresse IP. C'est une **requête DNS**.

Or le DNS classique circule en **clair**, comme une carte postale. Les sites visités, l'heure et la fréquence des visites sont lisibles par tous ceux qui croisent le trafic, de votre routeur à votre opérateur. Votre FAI ou un Wi-Fi public peut aussi modifier la réponse : page publicitaire imposée, adresse falsifiée.

Le **DNS chiffré (DoH, DNS over HTTPS)** place ces requêtes dans HTTPS, comme une carte postale glissée dans une enveloppe. Les navigateurs le prennent en charge depuis longtemps, mais côté Windows le réglage est enfoui, chaque fournisseur a sa propre URL, une seule erreur coupe la connexion, et en Chine continentale Cloudflare ou Google sont souvent injoignables en direct. La plupart des gens abandonnent avant la fin.

**DNS Shield remplace tout ce bricolage par un simple interrupteur.**

L'outil configure le DNS chiffré natif de Windows 11, indique s'il fonctionne réellement et si des requêtes fuient ailleurs, et permet — depuis la Chine continentale — de transmettre les requêtes DNS à un résolveur chiffré étranger via votre proxy local (Clash, v2rayN ou autre). En cas de panne, un bouton sur la page d'accueil restaure les réglages d'origine : vous ne restez jamais bloqué sans savoir quoi faire.

---

## Les problèmes concrets qu'il règle

- **« J'ai activé le DNS chiffré, mais est-ce que ça marche vraiment ? »**
  La page d'accueil affiche le DNS actif, le chiffrement des requêtes et un éventuel retour silencieux au clair. Le test de fuite effectue huit vérifications, dont une vraie requête DNS chiffrée de bout en bout.

- **« Je ne trouve pas les réglages DNS chiffré de Windows 11. »**
  Choisissez un fournisseur, cliquez sur Activer : le modèle DoH est enregistré, IPv4 et IPv6 sont configurés sur toutes les cartes actives, le repli en clair est bloqué et la résolution multi-cartes de Windows est désactivée.

- **« Cloudflare ou Google ne passent pas depuis la Chine continentale. »**
  L'application détermine si votre IP publique est en Chine continentale. Si vous y choisissez un fournisseur étranger, elle vous guide : configurez d'abord un proxy HTTP ou SOCKS5 local, puis activez la redirection DNS locale. Windows envoie les requêtes à DNS Shield sur le port 53 local, qui les chiffre et les transmet via le proxy. L'interface indique clairement si l'amont répond et si le proxy est bien utilisé.

- **« Depuis le DNS chiffré, la page de connexion de l'hôtel ne s'ouvre plus / plus d'Internet. »**
  Les portails captifs des hôtels, aéroports et campus reposent souvent sur un détournement DNS. DNS Shield garde sur l'accueil une zone de secours : Restaurer le DNS d'origine, Revenir en automatique (DHCP), et même les commandes `netsh` à recopier.

- **« Quel fournisseur choisir, et lequel est le plus rapide ? »**
  Dix fournisseurs sont intégrés (cinq en Chine continentale, cinq à l'étranger). Le test de vitesse mesure chaque point deux fois, garde le meilleur résultat et recommande le serveur joignable le plus rapide sur votre réseau. Vous pouvez aussi choisir manuellement : l'application vous rappelle simplement qu'aucune mesure ne justifie ce choix.

---

## Fonctionnalités

### Cinq langues d'interface

Basculez entre 简体中文, 繁體中文（香港）, English, Français et Español depuis le menu en haut à droite. Votre choix est mémorisé, sans redémarrage : l'interface et les messages se réaffichent dans la langue choisie, et les noms des fournisseurs restent leurs marques officielles.

### 10 fournisseurs DNS chiffrés, en Chine et à l'étranger

| Chine continentale | International |
| --- | --- |
| Alibaba AliDNS | Cloudflare |
| Tencent DNSPod | Google Public DNS |
| 360 Secure DNS | Quad9 |
| OneDNS Pure (ThreatBook) | AdGuard DNS |
| AdGuard Private (Ningping) | OpenDNS |

- Chaque entrée indique sa zone, le filtrage publicitaire, une description et l'état du dernier test.
- Test de vitesse en un clic, classement par latence et recommandation du meilleur serveur accessible.
- En cas d'échec, vous obtenez la cause réelle (délai dépassé, connexion réinitialisée, certificat invalide, proxy injoignable…) et la piste à vérifier, pas un simple « échec ».

### DNS chiffré au niveau système (Windows 11)

- S'appuie sur le DNS chiffré natif de Windows 11 : toutes les applications sont couvertes, pas seulement le navigateur.
- Configure IPv4 et IPv6 sur toutes les cartes réseau actives.
- Interdit le repli en clair : si le résolveur chiffré est injoignable, vous obtenez une erreur au lieu d'une fuite silencieuse.
- Désactive la résolution multi-cartes de Windows pour éviter les requêtes sortant par une autre interface.
- Vérifie au démarrage la prise en charge par votre version de Windows et l'explique clairement sinon.

### Redirection DNS locale : utiliser un DNS chiffré étranger depuis la Chine continentale

- Écoute sur `127.0.0.1:53` et `[::1]:53` (UDP et TCP), puis transmet en HTTPS au résolveur étranger choisi.
- Compatible avec un proxy local **HTTP** ou **SOCKS5**, y compris l'authentification par identifiant et mot de passe.
- Scanner de proxy intégré : détecte les ports Clash, v2rayN et équivalents déjà actifs sur la machine.
- Si l'amont est injoignable, une erreur est renvoyée — jamais de repli discret en clair.
- Cache des réponses et réutilisation des connexions chiffrées pour des requêtes rapides au quotidien.

### Test de fuite DNS : ne pas se raconter d'histoires

Le test vérifie point par point :

- si le DNS système actuel est réellement chiffré ;
- si toutes les cartes réseau ont été mises à jour ;
- si les règles de DNS chiffré de Windows sont correctes ;
- si Windows peut revenir au clair en cas d'échec ;
- si plusieurs cartes peuvent interroger en même temps ;
- si le pare-feu autorise le DNS non chiffré ;
- une vraie requête DNS chiffrée pour confirmer le trajet complet (en redirection locale, elle passe par le même proxy, sans faux positif) ;
- si la sortie réelle correspond bien au fournisseur sélectionné — pour éviter de croire utiliser A alors que le trafic passe par B.

### Test de vitesse et sélection automatique

- Teste les 10 fournisseurs en parallèle, deux mesures par point, la meilleure est retenue.
- Affiche latence, disponibilité et itinéraire (direct ou via proxy).
- Si vous activez l'interrupteur principal sans mesure existante, l'outil teste d'abord puis choisit le plus rapide.
- Le choix manuel reste toujours possible, avec un avertissement sur l'absence de données mesurées.

### Secours d'urgence et Wi-Fi publics

- Zone dédiée sur l'accueil : **Restaurer le DNS automatique** et **Revenir en DHCP**.
- Explique pourquoi les portails de connexion des hôtels, aéroports et campus ne s'affichent pas et comment s'en sortir.
- Fournit les commandes manuelles de restauration, même si l'application a été supprimée.
- À la fermeture, si la redirection DNS locale est active, le DNS système d'origine est restauré automatiquement.

### Démarrage avec Windows

- Un interrupteur, basé sur le Planificateur de tâches de Windows : lancement silencieux dans la zone de notification à l'ouverture de session.
- Aucune demande d'élévation UAC au démarrage.
- La redirection DNS locale précédemment active est rétablie automatiquement.
- Compatible Windows 10 et Windows 11.

### Icône de notification permanente

- Fermer la fenêtre la masque simplement dans la zone de notification ; la protection continue en arrière-plan.
- Menu contextuel : changer de fournisseur, lancer un test de vitesse, un test de fuite, restaurer le DNS ou quitter.
- Des bulles d'état informent pendant les changements (bascule / vérification / connecté / cause de l'échec).

### Mises à jour automatiques

- À chaque démarrage, DNS Shield vérifie en arrière-plan sur GitHub Releases si une version plus récente est disponible et vous propose de l'installer.
- Après votre accord, elle télécharge la mise à jour, vérifie que le fichier est bien un programme Windows valide et remplace le programme en cours d'exécution tout en conservant une copie de l'ancienne version.
- Une fois le remplacement terminé, vous pouvez choisir **Redémarrer maintenant** pour fermer et rouvrir DNS Shield immédiatement, ou **Plus tard** pour profiter de la nouvelle version au prochain lancement.
- La vérification ne demande que les informations de version à GitHub et n'envoie ni vos réglages ni votre historique d'utilisation.

---

## Captures d'écran

> Ces captures proviennent du mode démonstration intégré (`--simulate`) et ne modifient pas les réglages réels de votre PC.

| Test de vitesse | Test de fuite |
| --- | --- |
| ![Test de vitesse](docs/screenshots/02-speed.png) | ![Test de fuite](docs/screenshots/03-leak.png) |

| Proxy et diagnostics | Guide d'utilisation |
| --- | --- |
| ![Proxy et diagnostics](docs/screenshots/04-proxy.png) | ![Guide](docs/screenshots/05-guide.png) |

---

## Téléchargement et utilisation

### Configuration requise

| Élément | Exigence |
| --- | --- |
| Système | Windows 11 (21H2 / build 22000 ou ultérieur) pour toutes les fonctions. Windows 10 ne dispose pas du DNS chiffré système ; l'application l'indique. |
| Runtime | WebView2 Runtime (inclus dans Windows 11 ; installable depuis Microsoft pour les systèmes plus anciens) |
| Droits | Modifier le DNS système demande les droits administrateur : cliquez sur Oui au lancement |

### Installation

1. Téléchargez l'archive ZIP depuis la page **Releases** du dépôt.
2. Décompressez-la et vérifiez que `DNSShield.exe` et `WebView2Loader.dll` sont dans le **même dossier** (sans la DLL, le programme ne démarre pas).
3. Clic droit sur `DNSShield.exe` → **Exécuter en tant qu'administrateur**.
4. Au premier lancement, ouvrez **Test de vitesse** en haut à droite pour voir quels fournisseurs répondent et lequel est le plus rapide sur votre réseau.
5. Revenez dans **DNS Settings**, choisissez un fournisseur et cliquez sur **Activer** — ou actionnez directement l'interrupteur principal pour un test et une sélection automatiques.

### FAQ

**Que vérifie exactement le test de fuite DNS ? Que signifie « risque » ?**
Il contrôle le chiffrement du DNS système, la mise à jour de chaque carte, le repli possible en clair, l'interrogation simultanée multi-cartes, l'autorisation du DNS en clair par le pare-feu, puis envoie une vraie requête chiffrée et compare la sortie réelle au fournisseur choisi. En cas de « risque », suivez les conseils affichés. Plusieurs IP de sortie d'un même fournisseur (par exemple différents nœuds Google) ne déclenchent pas de fausse alerte.

**Comment configurer le DNS chiffré (DoH) sous Windows 11 ?**
Windows 11 intègre le DNS chiffré système, mais il faut renseigner l'IP du serveur DNS, le modèle DoH, activer « Chiffrement requis », et gérer IPv4/IPv6 ainsi que plusieurs cartes. DNS Shield fait tout en une étape et affiche l'état réel sur l'accueil. Contrairement au DNS sécurisé des navigateurs, il couvre toutes les applications.

**Détournement DNS de l'opérateur, empoisonnement DNS, publicités : que faire ?**
Passez le DNS système à un fournisseur public chiffré : les requêtes deviennent du chiffré et l'opérateur ou un Wi-Fi public ne peut plus les lire ni les modifier facilement. En Chine continentale, commencez par AliDNS, Tencent DNSPod ou 360 Secure DNS ; pour Cloudflare ou Google, associez un fournisseur étranger à la redirection DNS locale via votre proxy.

**J'utilise Clash / v2rayN, est-ce que le DNS peut encore fuir ?**
Oui. Les clients proxy capturent surtout le navigateur ou les applications utilisant le proxy système ; le DNS de Windows et d'autres logiciels peut encore partir en clair chez le FAI. La redirection DNS locale de DNS Shield pointe la carte vers `127.0.0.1`, chiffre la requête et l'envoie par votre proxy HTTP/SOCKS5 local au résolveur étranger.

**Quel DNS public est le plus rapide : Ali, Tencent, 360, Google ou Cloudflare ?**
Cela dépend de votre région et de votre connexion. La page de test mesure les 10 fournisseurs en parallèle, deux fois par point, classe par latence et indique lesquels passent en direct ou nécessitent un proxy.

**Windows 10 est-il pris en charge ?**
Windows 10 n'a pas de DNS chiffré (DoH) natif : l'application indique que le DNS chiffré système est indisponible. La redirection DNS locale, le proxy, le test de vitesse, les diagnostics et le secours restent utilisables. Pour l'ensemble des fonctions, utilisez Windows 11 (21H2 / build 22000+).

**Pourquoi les droits administrateur ?**
Modifier le DNS système et les réglages DoH par carte réseau exige l'élévation. DNS Shield ne touche qu'aux paramètres DNS.

**Je suis en Chine continentale, puis-je utiliser Cloudflare ou Google directement ?**
En général non. Dans **Proxy et diagnostics**, saisissez le port HTTP ou SOCKS5 de votre proxy local (ou cliquez sur **Scanner le proxy local**), enregistrez et testez la connexion, puis activez **Redirection DNS locale** et choisissez un amont étranger. Les cinq fournisseurs chinois fonctionnent en direct.

**J'ai activé et je n'ai plus Internet, que faire ?**
Ouvrez DNS Shield et cliquez sur **Restaurer le DNS automatique** ou **Revenir en DHCP** sur l'accueil. Si le programme ne démarre plus, utilisez la commande `netsh` fournie dans la zone de secours pour remettre le DNS en automatique.

**La page de connexion du Wi-Fi de l'hôtel n'apparaît pas ?**
Cliquez sur **Revenir en DHCP**, terminez la connexion et vérifiez qu'Internet fonctionne, puis réactivez le DNS chiffré.

**Quelle différence avec le « DNS sécurisé » du navigateur ?**
Le DNS sécurisé du navigateur ne concerne que ce navigateur. DNS Shield configure le DNS chiffré au niveau de Windows : toutes les applications (WeChat, jeux, outils en ligne de commande…) sont couvertes.

**L'application envoie-t-elle mes données quelque part ?**
Non. Il n'existe aucun serveur de l'auteur : réglages et journaux restent sur votre PC (par défaut `%APPDATA%\DnsShield`). Les requêtes DNS vont directement au fournisseur que vous avez choisi. Au démarrage, la recherche de mise à jour interroge uniquement les informations de version de GitHub et n'envoie ni vos réglages ni votre historique d'utilisation.

**Comment désinstaller complètement ?**
Désactivez le DNS chiffré dans l'application et restaurez le DNS d'origine, désactivez le démarrage avec Windows, quittez le programme puis supprimez son dossier. Vous pouvez aussi supprimer `%APPDATA%\DnsShield`.

---

## Compiler depuis les sources

Prérequis : Rust (chaîne GNU `x86_64-pc-windows-gnu`) et MinGW-w64 (pour `windres` et l'éditeur de liens).

```powershell
git clone https://github.com/woosphinx/DNS-Shield.git
cd DNS-Shield
cargo build --release
```

Le premier build télécharge les dépendances ; une fois en cache, vous pouvez ajouter `--offline`.

Sorties dans `target\release\` :

- `DNSShield.exe`
- `WebView2Loader.dll` (copiée automatiquement par le script de build ; doit accompagner l'exécutable)

Détails d'architecture, arborescence, options en ligne de commande et notes de développement : [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md).

---

## Version

**v1.1.1** (2026-12-18) — corrige le démarrage automatique et l'activation de la fenêtre.

- Corrige l'absence d'icône dans la zone de notification et de fenêtre principale au démarrage, ainsi que l'impossibilité de réafficher la fenêtre.
- Corrige automatiquement le chemin d'une tâche de démarrage obsolète lors d'un lancement en administrateur.

**v1.1.0** (2026-12-18) — ajoute les cinq langues d'interface et les mises à jour automatiques.

- L'interface est disponible en chinois simplifié, chinois traditionnel (Hong Kong), anglais, français et espagnol, avec les README correspondants.
- Au démarrage, l'application vérifie s'il existe une nouvelle version sur GitHub ; après confirmation, elle la télécharge, remplace le programme actuel et permet de redémarrer DNS Shield pour l'appliquer.

**v1.0.0** (2026-12-17) — première version publique.

Toutes les fonctions principales sont incluses : 10 fournisseurs DNS chiffrés, test de vitesse et sélection automatique, DNS chiffré système Windows 11, redirection DNS locale avec proxy local, test de fuite, diagnostics réseau, secours d'urgence et aide aux portails captifs, démarrage avec Windows, icône de notification et messages d'état.

---

## Une remarque

DNS Shield modifie la configuration DNS du système, et rien ne garantit une confidentialité parfaite en ligne. Le DNS chiffré masque les **noms de domaine** consultés, mais les sites eux-mêmes, l'empreinte de l'appareil ou les caractéristiques du trafic peuvent encore révéler des informations.

Le logiciel touche aux réglages réseau. La restauration est prévue pour être simple, mais mieux vaut repérer les boutons de secours de l'accueil avant de commencer. Si DNS Shield vous a rendu service, une étoile sur GitHub fait toujours plaisir.