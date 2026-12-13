# Projet 4 – Système IoT sécurisé en BLE

Chaîne de communication sécurisée entre un **capteur ESP32** et une **passerelle PC Windows** via Bluetooth Low Energy. Le capteur mesure une valeur tactile et l'envoie chiffrée ; la passerelle vérifie l'intégrité, bloque les rejeux, déchiffre et affiche la donnée.

## Architecture

```
┌──────────────────┐   BLE (LE Secure Connections)   ┌─────────────────────┐
│  ESP32 (capteur) │ ──────────────────────────────▶ │  PC Windows         │
│  touchRead(T0)   │   notification [nonce|ct|tag]   │  gateway.py (bleak) │
│  AES-128-GCM     │                                 │  GCM + anti-rejeu   │
└──────────────────┘                                 └─────────────────────┘
```

## Mécanismes de sécurité

Deux couches indépendantes :

| Couche | Mécanisme | Rôle |
|---|---|---|
| Liaison BLE | LE Secure Connections, MITM, passkey 6 chiffres, bonding | Authentification de l'appairage + chiffrement du lien |
| Application | AES-128-GCM | Confidentialité + intégrité (tag d'authentification 16 octets) |
| Application | Compteur dans le nonce | Protection anti-rejeu |

### Format du paquet notifié

```
[ Nonce : 12 o ][ Ciphertext : n o ][ Tag GCM : 16 o ]
```

Le nonce contient le compteur de paquets (4 octets, big-endian) suivi d'un identifiant fixe d'appareil (`E5 32 01 00`) et de zéros.

### Anti-rejeu et unicité du nonce

- **Côté capteur** : le compteur est persistant en mémoire NVS. Les numéros sont réservés par blocs de 100 ; après un redémarrage, le capteur repart de la limite sauvegardée. Un nonce n'est donc **jamais réutilisé** avec la même clé (condition essentielle pour AES-GCM).
- **Côté passerelle** : seuls les compteurs **strictement croissants** sont acceptés. Le dernier compteur valide est écrit dans `last_counter.txt`, ce qui garde la protection active après un redémarrage de la passerelle.

## Structure du dépôt

```
.
├── code/code.ino        # Firmware ESP32 (Arduino)
├── gateway.py           # Passerelle BLE (Python)
├── last_counter.txt     # État runtime de la passerelle (généré automatiquement)
└── README.md
```

> Avec l'IDE Arduino, le dossier d'un sketch doit porter le même nom que le fichier `.ino` (ex. `code/code.ino`).

## Prérequis

**Matériel** : carte ESP32 (ESP32 Dev Module) et PC Windows avec Bluetooth LE.

**Firmware** : Arduino IDE avec le core **Arduino-ESP32 3.x**.

**Passerelle** :

```bash
pip install bleak cryptography
```

## Mise en route

### 1. Flasher le capteur

1. Ouvrir `code/code.ino` dans l'IDE Arduino.
2. Sélectionner la carte **ESP32 Dev Module**.
3. Téléverser, puis ouvrir le moniteur série à **115200 bauds**.

Le capteur se met en publicité sous le nom `ESP32_Secure_Sensor`.

### 2. Appairer l'ESP32 dans Windows

Dans *Paramètres → Bluetooth et appareils*, ajouter `ESP32_Secure_Sensor` et saisir le PIN **123456**.

### 3. Lancer la passerelle

```bash
python gateway.py
```

Sortie attendue :

```
[RX OK | Cpt #3059] Donnee authentifiee : touch=72
```

La passerelle se reconnecte automatiquement en cas de perte de liaison.

## Démonstrations des protections

Chaque option simule une attaque ou une erreur pour montrer le rejet correspondant :

| Commande | Scénario | Résultat attendu |
|---|---|---|
| `python gateway.py --demo-raw` | Affiche la trame brute en hexadécimal | Trame visible, donnée illisible (chiffrée) |
| `python gateway.py --demo-tamper` | Un bit du tag GCM est modifié en transit | `[RX REJET] Tag GCM invalide` |
| `python gateway.py --demo-bad-key` | Déchiffrement avec une mauvaise clé | `[RX REJET] Tag GCM invalide` |
| `python gateway.py --demo-replay` | Chaque paquet valide est rejoué immédiatement | `[RX REJET] Rejeu détecté` |

## Paramètres

| Paramètre | Valeur | Emplacement |
|---|---|---|
| Nom BLE | `ESP32_Secure_Sensor` | firmware + `gateway.py` |
| Service UUID | `4fafc201-1fb5-459e-8fcc-c5c9c331914b` | firmware + `gateway.py` |
| Characteristic UUID | `beb5483e-36e1-4688-b7f5-ea07361b26a8` | firmware + `gateway.py` |
| Passkey | `123456` | firmware |
| MTU demandé | 185 (paquet de ~39 o > 20 o du MTU par défaut) | firmware |
| Période d'envoi | 2 s | firmware |

## Limites connues

- La **clé AES-128 est codée en dur** dans le firmware et dans `gateway.py` (clé pré-partagée). C'est acceptable pour une démonstration pédagogique, mais en production il faut un provisionnement sécurisé ou un échange de clés.
- Le **passkey est statique** (`123456`) : l'appairage est protégé contre le MITM seulement tant que ce code reste secret.
- Le compteur anti-rejeu côté passerelle est un simple fichier texte, non protégé en intégrité.
- La donnée mesurée (`touchRead`) est volontairement simple : le projet porte sur la sécurité du transport.

## Avertissement

Projet à vocation pédagogique. Ne pas réutiliser les clés et le passkey de ce dépôt dans un système réel.
