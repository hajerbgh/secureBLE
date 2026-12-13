/*
 * Projet 4 - Systeme IoT securise en BLE
 * Capteur : ESP32 (capteur tactile interne GPIO4 / T0)
 * Securite :
 *   - Authentification + chiffrement de la liaison : LE Secure Connections, MITM, passkey 6 chiffres, bonding
 *   - Confidentialite + integrite applicatives : AES-128-GCM (nonce 12 o = compteur + identifiant)
 *   - Anti-rejeu : compteur dans le nonce, verifie cote passerelle
 * Format du paquet notifie : [Nonce 12 o][Ciphertext n o][Tag GCM 16 o]
 * Cartes : ESP32 Dev Module, Arduino-ESP32 core 3.x
 */
#include <BLEDevice.h>
#include <BLEServer.h>
#include <BLEUtils.h>
#include <BLE2902.h>
#include "esp_gap_ble_api.h"
#include "mbedtls/gcm.h"
#include <Preferences.h>   // memoire NVS : le compteur survit aux redemarrages

#define DEVICE_NAME         "ESP32_Secure_Sensor"
#define SERVICE_UUID        "4fafc201-1fb5-459e-8fcc-c5c9c331914b"
#define CHARACTERISTIC_UUID "beb5483e-36e1-4688-b7f5-ea07361b26a8"

#define BLE_PASSKEY 123456

// Cle pre-partagee AES-128 (identique dans gateway.py)
const uint8_t AES_KEY[16] = {
  0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
  0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c
};

BLEServer* pServer = nullptr;
BLECharacteristic* pCharacteristic = nullptr;
volatile bool deviceConnected = false;
uint32_t packetCounter = 0;

// Compteur persistant : on reserve les numeros par blocs de 100 en NVS.
// Apres un redemarrage, on repart de la limite sauvegardee, donc un numero
// (et donc un nonce) n'est JAMAIS reutilise avec la meme cle.
Preferences prefs;
const uint32_t COUNTER_BLOCK = 100;
uint32_t counterLimit = 0;

class MyServerCallbacks : public BLEServerCallbacks {
  void onConnect(BLEServer* s) override {
    deviceConnected = true;
    Serial.println("[BLE] Client connecte.");
  }
  void onDisconnect(BLEServer* s) override {
    deviceConnected = false;
    Serial.println("[BLE] Client deconnecte. Relance advertising...");
    BLEDevice::startAdvertising();
  }
};

class MySecurityCallbacks : public BLESecurityCallbacks {
  uint32_t onPassKeyRequest() override {
    Serial.println("[SEC] Demande de Passkey.");
    return BLE_PASSKEY;
  }
  void onPassKeyNotify(uint32_t pass_key) override {
    Serial.printf("[SEC] Passkey a saisir sur la passerelle : %06u\n", pass_key);
  }
  bool onConfirmPIN(uint32_t pass_key) override {
    return (pass_key == BLE_PASSKEY);
  }
  bool onSecurityRequest() override {
    return true;
  }
  void onAuthenticationComplete(esp_ble_auth_cmpl_t cmpl) override {
    if (cmpl.success) {
      Serial.println("[SEC] Appairage & chiffrement BLE reussis !");
    } else {
      Serial.printf("[SEC] Echec appairage (raison: 0x%x)\n", cmpl.fail_reason);
    }
  }
};

// AES-128-GCM : retourne la taille totale du paquet, 0 en cas d'erreur
size_t encryptPacket(const uint8_t* plaintext, size_t len, uint32_t counter, uint8_t* out) {
  uint8_t nonce[12] = {0};
  nonce[0] = (counter >> 24) & 0xFF;
  nonce[1] = (counter >> 16) & 0xFF;
  nonce[2] = (counter >> 8)  & 0xFF;
  nonce[3] = counter & 0xFF;
  nonce[4] = 0xE5; nonce[5] = 0x32; nonce[6] = 0x01; nonce[7] = 0x00;

  memcpy(out, nonce, 12);

  mbedtls_gcm_context gcm;
  mbedtls_gcm_init(&gcm);
  if (mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, AES_KEY, 128) != 0) {
    mbedtls_gcm_free(&gcm);
    return 0;
  }

  int ret = mbedtls_gcm_crypt_and_tag(&gcm, MBEDTLS_GCM_ENCRYPT, len,
                                      nonce, 12, nullptr, 0,
                                      plaintext, out + 12,
                                      16, out + 12 + len);
  mbedtls_gcm_free(&gcm);
  if (ret != 0) return 0;
  return 12 + len + 16;
}

void setup() {
  Serial.begin(115200);
  delay(500);
  Serial.println("Demarrage Capteur IoT BLE Securise...");

  prefs.begin("blesec", false);
  packetCounter = prefs.getUInt("ctr", 0);        // derniere limite reservee
  counterLimit  = packetCounter + COUNTER_BLOCK;
  prefs.putUInt("ctr", counterLimit);             // on reserve le prochain bloc
  Serial.printf("[BOOT] Compteur de depart : %u (limite %u)\n", packetCounter, counterLimit);

  BLEDevice::init(DEVICE_NAME);
  BLEDevice::setMTU(185);                                   // paquet de 39 o > 20 o (MTU 23 par defaut)
  BLEDevice::setSecurityCallbacks(new MySecurityCallbacks());

  BLESecurity* pSecurity = new BLESecurity();
  pSecurity->setAuthenticationMode(ESP_LE_AUTH_REQ_SC_MITM_BOND);
  pSecurity->setCapability(ESP_IO_CAP_OUT);
  pSecurity->setInitEncryptionKey(ESP_BLE_ENC_KEY_MASK | ESP_BLE_ID_KEY_MASK);

  uint32_t passkey = BLE_PASSKEY;
  esp_ble_gap_set_security_param(ESP_BLE_SM_SET_STATIC_PASSKEY, &passkey, sizeof(uint32_t));

  pServer = BLEDevice::createServer();
  pServer->setCallbacks(new MyServerCallbacks());

  BLEService* pService = pServer->createService(SERVICE_UUID);
  pCharacteristic = pService->createCharacteristic(
    CHARACTERISTIC_UUID,
    BLECharacteristic::PROPERTY_READ | BLECharacteristic::PROPERTY_NOTIFY
  );
  pCharacteristic->setAccessPermissions(ESP_GATT_PERM_READ_ENCRYPTED);
  pCharacteristic->addDescriptor(new BLE2902());
  pService->start();

  BLEAdvertising* pAdvertising = BLEDevice::getAdvertising();
  pAdvertising->addServiceUUID(SERVICE_UUID);
  pAdvertising->setScanResponse(true);
  BLEDevice::startAdvertising();

  Serial.println("En attente de connexion de la passerelle...");
}

void loop() {
  if (deviceConnected) {
    packetCounter++;
    if (packetCounter >= counterLimit) {            // bloc epuise : on reserve le suivant
      counterLimit += COUNTER_BLOCK;
      prefs.putUInt("ctr", counterLimit);
    }

    uint16_t touchVal = touchRead(T0);   // T0 = GPIO4
    char payload[32];
    int payloadLen = snprintf(payload, sizeof(payload), "touch=%u", touchVal);

    uint8_t packet[64];
    size_t totalLen = encryptPacket((uint8_t*)payload, payloadLen, packetCounter, packet);

    if (totalLen > 0) {
      pCharacteristic->setValue(packet, totalLen);
      pCharacteristic->notify();
      Serial.printf("[TX #%u] Clair: '%s' -> Chiffre (%u octets)\n", packetCounter, payload, (unsigned)totalLen);
    }
  }
  delay(2000);
}