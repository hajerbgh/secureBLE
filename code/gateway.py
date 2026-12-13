"""
Passerelle BLE (PC Windows) - Projet 4
Role : se connecter au capteur ESP32, s'abonner aux notifications,
       verifier l'integrite (tag GCM) et l'anti-rejeu (compteur), dechiffrer et afficher.

Prerequis : pip install bleak cryptography
            ESP32 deja appaire dans Windows (PIN 123456)

Exemples d'utilisation :
  python gateway.py
  python gateway.py --demo-raw
  python gateway.py --demo-tamper
  python gateway.py --demo-bad-key
  python gateway.py --demo-replay
"""
import argparse
import asyncio
from bleak import BleakScanner, BleakClient
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

DEVICE_NAME = "ESP32_Secure_Sensor"
SERVICE_UUID = "4fafc201-1fb5-459e-8fcc-c5c9c331914b"
CHAR_UUID = "beb5483e-36e1-4688-b7f5-ea07361b26a8"

# Meme cle que le firmware
AES_KEY = bytes([
    0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
    0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c,
])

# Cle volontairement fausse pour tester le rejet d'integrite / mauvaise cle
BAD_AES_KEY = bytes([
    0x2c, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
    0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c,
])

aesgcm = AESGCM(AES_KEY)
bad_aesgcm = AESGCM(BAD_AES_KEY)

# Anti-rejeu : on n'accepte que des compteurs strictement croissants.
# Le dernier compteur est sauvegarde dans un fichier : il survit aux redemarrages
# de la passerelle, donc un paquet d'une ancienne session reste rejete.
COUNTER_FILE = "last_counter.txt"


def load_counter() -> int:
    try:
        with open(COUNTER_FILE) as f:
            return int(f.read().strip())
    except Exception:
        return 0


def save_counter(value: int):
    with open(COUNTER_FILE, "w") as f:
        f.write(str(value))


last_counter = load_counter()


def parse_args():
    parser = argparse.ArgumentParser(description="Passerelle BLE securisee - Projet 4")
    parser.add_argument("--demo-raw", action="store_true", help="Affiche la trame brute en hexadecimal")
    parser.add_argument("--demo-tamper", action="store_true", help="Simule l'alteration d'un bit sur le paquet recu")
    parser.add_argument("--demo-bad-key", action="store_true", help="Teste le dechiffrement avec une mauvaise cle AES")
    parser.add_argument("--demo-replay", action="store_true", help="Rejoue immediatement chaque paquet recu")
    return parser.parse_args()


def make_notify_handler(args):
    def on_notify(_sender, data: bytearray):
        global last_counter
        raw = bytes(data)

        if args.demo_raw:
            print(f"[BRUT HEX] ({len(raw)} octets) : {raw.hex()}")

        if len(raw) < 12 + 16 + 1:
            print(f"[RX REJET] Paquet trop court ({len(raw)} octets) - MTU ou donnees tronquees ?")
            return

        nonce = raw[:12]
        ct_and_tag = bytearray(raw[12:])
        counter = int.from_bytes(nonce[:4], "big")

        # Simulation d'une alteration en transit (1 bit flippe sur le dernier octet = tag GCM)
        if args.demo_tamper:
            ct_and_tag[-1] ^= 0x01

        if counter <= last_counter:
            print(f"[RX REJET] Rejeu detecte (compteur {counter} <= {last_counter})")
            return

        cipher_verifier = bad_aesgcm if args.demo_bad_key else aesgcm

        try:
            plaintext = cipher_verifier.decrypt(nonce, bytes(ct_and_tag), None)
        except InvalidTag:
            print(f"[RX REJET] Tag GCM invalide (cpt #{counter}) : donnee alteree ou mauvaise cle")
            return

        last_counter = counter
        save_counter(counter)
        print(f"[RX OK | Cpt #{counter}] Donnee authentifiee : {plaintext.decode()}")

        # Simulation d'un paquet rejoue immediatement
        if args.demo_replay and not args.demo_tamper and not args.demo_bad_key:
            on_notify(_sender, raw)

    return on_notify


async def find_device():
    print("Recherche du capteur BLE...")
    return await BleakScanner.find_device_by_filter(
        lambda d, adv: (d.name == DEVICE_NAME) or (SERVICE_UUID in (adv.service_uuids or [])),
        timeout=15.0,
    )


async def main(args):
    notify_handler = make_notify_handler(args)

    while True:
        device = await find_device()
        if device is None:
            print("Capteur introuvable. Verifie que l'ESP32 est allume. Nouvelle tentative...")
            continue

        print(f"Capteur trouve : {device.name} [{device.address}]")
        disconnected = asyncio.Event()
        try:
            async with BleakClient(device, disconnected_callback=lambda c: disconnected.set()) as client:
                print("Connecte. Abonnement aux notifications chiffrees...")
                await client.start_notify(CHAR_UUID, notify_handler)
                print("Acquisition en cours (Ctrl+C pour arreter).")
                await disconnected.wait()
                print("Capteur deconnecte.")
        except Exception as e:
            print(f"Erreur : {e}. Nouvelle tentative dans 3 s...")
            await asyncio.sleep(3)


if __name__ == "__main__":
    cli_args = parse_args()
    try:
        asyncio.run(main(cli_args))
    except KeyboardInterrupt:
        print("\nArret de la passerelle.")