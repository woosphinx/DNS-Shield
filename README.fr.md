# DNS Shield

DNS chiffré pour Windows, activé avec un seul interrupteur. Choisissez **DoH unique** pour confier tous les domaines à un même fournisseur. Choisissez **Répartition intelligente** pour résoudre directement les domaines nationaux et via votre proxy les domaines étrangers.

## Depuis la page d'accueil

1. Placez `DNSShield.exe` et `WebView2Loader.dll` dans le même dossier, puis exécutez le programme. Modifier le DNS système nécessite des droits administrateur.
2. Choisissez un mode sur la page d'accueil. Lors de la première utilisation, **DoH unique · Alibaba AliDNS** est sélectionné par défaut. Vous pouvez aussi choisir **Tencent DNSPod** ou d'autres fournisseurs dans la liste déroulante.
3. Activez l'interrupteur à droite. Attendez que la page d'accueil affiche **Protégé**, puis vérifiez le fournisseur utilisé. Pour des contrôles plus poussés, ouvrez **Vérification de sécurité**.

Lorsque la protection est désactivée, choisir un mode ne modifie que l'option utilisée lors de la prochaine activation. Lorsqu'elle est activée, cliquer sur l'autre mode bascule immédiatement sans désactiver d'abord. Le programme mémorise le dernier mode appliqué et conserve séparément le fournisseur DoH unique et les deux flux amont de Répartition intelligente.

## Quel mode choisir

| | DoH unique | Répartition intelligente |
| --- | --- | --- |
| Idéal pour | La navigation quotidienne avec un minimum de configuration | Les utilisateurs disposant déjà d'un proxy et souhaitant choisir les flux amont selon le domaine |
| Chemin des requêtes | Avec Alibaba ou DNSPod, Windows envoie directement les requêtes DoH à ce fournisseur | Le service DNS local choisit les flux amont directs nationaux ou via le proxy étranger selon les règles |
| Proxy requis ? | Non pour les fournisseurs nationaux. Un proxy est requis pour sélectionner un flux amont étranger sur la page d'accueil | Nécessite un proxy local HTTP, SOCKS5 ou transparent fonctionnel |
| Où modifier | Liste déroulante de la page d'accueil | Page d'accueil → Paramètres de répartition |

DoH est un moyen d'envoyer des requêtes DNS via HTTPS. DNS Shield ne gère que la résolution des noms de domaine. Les pages web, les téléchargements et les autres trafics applicatifs suivent toujours vos paramètres réseau existants. Si un navigateur définit son propre DNS sécurisé, il peut contourner les paramètres système.

### Configurer la Répartition intelligente

Dans **Paramètres DNS → Proxy et diagnostics**, saisissez l'adresse et le port fournis par votre logiciel proxy, ou choisissez Proxy transparent / TUN. Enregistrez et testez la connexion, puis choisissez **Répartition intelligente** sur la page d'accueil. Le programme vérifie si le proxy peut effectuer des requêtes chiffrées et prend en charge le DNS système dès que l'écoute locale est prête.

Dans **Paramètres DNS**, vous pouvez définir séparément les fournisseurs nationaux et étrangers. Pour les domaines non couverts par les règles, choisissez priorité nationale, priorité étrangère ou priorité à la confidentialité. Avec la priorité à la confidentialité, si la requête étrangère échoue pour un domaine inconnu, l'échec est renvoyé au lieu d'envoyer la requête à un flux amont national.

Si le proxy est temporairement indisponible, consultez l'état réel sur la page d'accueil. Avec la politique normale, le programme peut temporairement utiliser un DNS chiffré national. Si vous souhaitez uniquement utiliser un flux amont national, choisissez directement **DoH unique**.

## En cas de problème de connexion

| Symptôme | Action suggérée |
| --- | --- |
| Le Wi-Fi d'un hôtel ou d'un aéroport demande une authentification | Cliquez sur **Ouvrir la page de connexion** et terminez l'authentification dans le navigateur. Lorsque l'interception est confirmée et que le DNS automatique était utilisé à l'origine, le programme peut temporairement libérer le Wi-Fi géré actuel. La protection chiffrée peut être suspendue pendant la connexion. |
| Un fournisseur unique est instable | Consultez les résultats pour le réseau actuel dans **Paramètres DNS → Test de débit**, puis choisissez un autre fournisseur. |
| Impossible de résoudre après avoir activé la Répartition intelligente | Vérifiez que le proxy fonctionne, que son port est correct et que le port 53 local n'est pas occupé par un autre programme. |
| Annuler les modifications de DNS Shield | Cliquez sur **Restaurer les paramètres d'origine** pour revenir à l'instantané d'avant l'activation. Privilégiez cette option si vous utilisiez un DNS manuel. |
| Aucun instantané disponible et le réseau autorise le DNS automatique | Dans **Vérification de sécurité**, choisissez **Revenir en automatique (DHCP)**. Cela modifie les paramètres DNS manuels. |

Avant de quitter ou de mettre à jour, utilisez **Quitter** dans le menu de la zone de notification et attendez la fin de la restauration. Avec la redirection locale, les cartes réseau peuvent pointer vers `127.0.0.1` ou `::1` ; ne terminez pas directement le processus d'arrière-plan.

## Compiler depuis les sources

Utilisez Windows x64, Rust et Cargo. L'interface nécessite le runtime WebView2. La chaîne d'outils GNU a besoin de `dlltool` et `windres` de MinGW. Dans un dossier contenant `Cargo.toml` à la racine, `src` et `web`, exécutez :

```powershell
cargo test --locked -- --test-threads=1
cargo build --release --locked
```

Le programme compilé se trouve dans `target\release`. Vous pouvez d'abord essayer le mode simulation avec un dossier de données isolé pour éviter de modifier les vraies cartes réseau.

```powershell
.\target\release\DNSShield.exe --simulate --no-elevate --data-dir "$env:TEMP\DNSShield-Demo"
```

Le dossier de données par défaut est `%APPDATA%\DnsShield` ; utilisez `--data-dir` pour en spécifier un autre. La configuration, les instantanés de restauration et les journaux peuvent contenir des informations réseau locales. N'envoyez pas tout le dossier de données dans un dépôt ou un rapport de problème.

[Licence](LICENSE)