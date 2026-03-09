# IoT Mobile App Security Analysis

## Learning Objectives
- Decompile and reverse engineer IoT companion mobile apps
- Extract hardcoded credentials, API keys, and endpoints
- Intercept and modify app-to-cloud and app-to-device traffic
- Exploit insecure local storage and data leakage
- Bypass certificate pinning and root/jailbreak detection

## 1. IoT Mobile App Architecture

### 1.1 Communication Patterns
```
IoT Mobile App Communication:
┌────────────┐         ┌──────────────┐         ┌────────────┐
│  Mobile    │  Cloud   │   Vendor     │  Cloud   │ IoT Device │
│  App       │◄───────►│   API        │◄───────►│            │
└────┬───────┘  HTTPS   └──────────────┘  MQTT   └────────────┘
     │                                                  ▲
     │              Local Network                       │
     └──────────────────────────────────────────────────┘
              BLE / WiFi / Direct HTTP

Attack Surface:
1. App binary (hardcoded secrets, logic flaws)
2. App-to-cloud communication (API vulnerabilities)
3. App-to-device local communication (BLE/HTTP)
4. Local data storage (tokens, credentials)
5. Inter-process communication (intents, URL schemes)
```

### 1.2 Setting Up Analysis Environment
```bash
# Android analysis setup
sudo apt install -y default-jdk apktool jadx adb

# Install Frida for dynamic analysis
pip install frida-tools objection

# iOS analysis (requires macOS)
brew install ideviceinstaller ios-deploy

# MobSF - Mobile Security Framework (automated)
docker run -it --rm -p 8000:8000 opensecurity/mobile-security-framework-mobsf

# Android emulator with root
# Use Genymotion or Android Studio AVD with Google APIs

# Proxy setup for traffic interception
# Install Burp Suite / mitmproxy CA certificate on device
```

## 2. Static Analysis (Android)

### 2.1 APK Decompilation
```bash
# Download APK from device
adb shell pm list packages | grep -i "iot\|smart\|home"
adb shell pm path com.vendor.iot.app
adb pull /data/app/com.vendor.iot.app/base.apk

# OR download from APK mirror sites
# apkpure.com, apkmirror.com

# Decompile with apktool (resources + smali)
apktool d base.apk -o decompiled/

# Decompile with jadx (Java source code)
jadx base.apk -d jadx_output/

# Decompile with jadx GUI
jadx-gui base.apk
```

### 2.2 Secrets Extraction
```bash
# Search for hardcoded credentials and API keys
grep -rn "api[_-]key\|apikey\|api_secret\|secret_key" jadx_output/
grep -rn "password\|passwd\|pwd" jadx_output/
grep -rn "token\|bearer\|authorization" jadx_output/
grep -rn "https\?://[a-zA-Z0-9./\-]+" jadx_output/ | grep -v "schemas\|android\|google\|w3.org"

# Search for encryption keys
grep -rn "AES\|DES\|RSA\|encrypt\|decrypt\|cipher" jadx_output/
grep -rn "[A-Fa-f0-9]\{32,\}" jadx_output/  # Hex strings (possible keys)
grep -rn "[A-Za-z0-9+/=]\{40,\}" jadx_output/  # Base64 (possible keys)

# Firebase/cloud configuration
find decompiled/ -name "google-services.json"
grep -rn "firebase\|firestore\|amazonaws\|azure" jadx_output/

# Certificate pinning configuration
grep -rn "sha256\|pin-sha\|CertificatePinner\|TrustManager" jadx_output/

# Search for MQTT/IoT specific configs
grep -rn "mqtt\|1883\|8883\|broker\|subscribe\|publish" jadx_output/
grep -rn "ble\|bluetooth\|gatt\|characteristic" jadx_output/

# Using trufflehog for automated secret detection
trufflehog filesystem jadx_output/
```

### 2.3 Automated Analysis with MobSF
```bash
# Upload APK to MobSF web interface at http://localhost:8000
# MobSF performs:
# - Manifest analysis (permissions, exported components)
# - Code analysis (hardcoded secrets, insecure functions)
# - Binary analysis (native libraries)
# - Certificate analysis
# - Network security configuration check

# MobSF API for automation
curl -X POST "http://localhost:8000/api/v1/upload" \
  -H "Authorization: API_KEY" \
  -F "file=@base.apk"

curl "http://localhost:8000/api/v1/scan" \
  -H "Authorization: API_KEY" \
  -d "scan_type=apk&file_name=base.apk&hash=HASH"
```

## 3. Dynamic Analysis

### 3.1 Traffic Interception
```bash
# Setup mitmproxy
mitmproxy --mode regular -p 8080 --ssl-insecure

# Configure Android proxy
adb shell settings put global http_proxy 192.168.1.100:8080

# Install CA certificate on Android
# Push cert to device
adb push ~/.mitmproxy/mitmproxy-ca-cert.cer /sdcard/
# Settings > Security > Install from storage

# For Android 7+ (user certs not trusted by default)
# Method 1: Add network security config to APK
# Method 2: Use Magisk + MoveCertificates module
# Method 3: Use Frida to bypass
```

### 3.2 Certificate Pinning Bypass
```javascript
// Frida script to bypass SSL pinning (universal)
// Save as bypass_pinning.js

Java.perform(function() {
    // Bypass TrustManager
    var TrustManager = Java.registerClass({
        name: 'com.custom.TrustManager',
        implements: [Java.use('javax.net.ssl.X509TrustManager')],
        methods: {
            checkClientTrusted: function(chain, authType) {},
            checkServerTrusted: function(chain, authType) {},
            getAcceptedIssuers: function() { return []; }
        }
    });

    var SSLContext = Java.use('javax.net.ssl.SSLContext');
    var sslContext = SSLContext.getInstance('TLS');
    sslContext.init(null, [TrustManager.$new()], null);

    // Bypass OkHttp CertificatePinner
    try {
        var CertificatePinner = Java.use('okhttp3.CertificatePinner');
        CertificatePinner.check.overload('java.lang.String', 'java.util.List').implementation = function() {
            console.log('[+] OkHttp pinning bypassed for: ' + arguments[0]);
        };
    } catch(e) {}

    // Bypass Retrofit/OkHttp3
    try {
        var OkHttpClient = Java.use('okhttp3.OkHttpClient$Builder');
        OkHttpClient.certificatePinner.implementation = function(pinner) {
            console.log('[+] OkHttp3 pinner removed');
            return this;
        };
    } catch(e) {}

    console.log('[*] SSL Pinning bypass loaded');
});

// Run: frida -U -f com.vendor.iot.app -l bypass_pinning.js --no-pause
```

### 3.3 Runtime Manipulation with Frida
```javascript
// Hook IoT-specific functions
Java.perform(function() {
    // Hook BLE communication
    var BluetoothGatt = Java.use('android.bluetooth.BluetoothGatt');
    BluetoothGatt.writeCharacteristic.implementation = function(char) {
        var value = char.getValue();
        console.log('[BLE WRITE] UUID: ' + char.getUuid().toString());
        console.log('[BLE WRITE] Data: ' + bytesToHex(value));
        return this.writeCharacteristic(char);
    };

    // Hook MQTT publish
    try {
        var MqttClient = Java.use('org.eclipse.paho.client.mqttv3.MqttAsyncClient');
        MqttClient.publish.overload('java.lang.String', 'org.eclipse.paho.client.mqttv3.MqttMessage')
            .implementation = function(topic, message) {
                console.log('[MQTT PUB] Topic: ' + topic);
                console.log('[MQTT PUB] Payload: ' + message.toString());
                return this.publish(topic, message);
            };
    } catch(e) {}

    // Hook encryption/decryption
    var Cipher = Java.use('javax.crypto.Cipher');
    Cipher.doFinal.overload('[B').implementation = function(input) {
        var result = this.doFinal(input);
        var mode = this.getOpmode ? "ENCRYPT" : "DECRYPT";
        console.log('[CRYPTO ' + mode + '] Input: ' + bytesToHex(input));
        console.log('[CRYPTO ' + mode + '] Output: ' + bytesToHex(result));
        return result;
    };

    function bytesToHex(bytes) {
        var hex = [];
        for (var i = 0; i < bytes.length; i++) {
            hex.push(('0' + (bytes[i] & 0xFF).toString(16)).slice(-2));
        }
        return hex.join('');
    }
});
```

### 3.4 Using Objection for Quick Analysis
```bash
# Objection - runtime mobile exploration
pip install objection

# Patch APK with Frida gadget
objection patchapk --source base.apk

# Install patched APK
adb install base.objection.apk

# Connect and explore
objection -g com.vendor.iot.app explore

# Useful commands inside objection:
# Disable SSL pinning
> android sslpinning disable

# Dump keystore
> android keystore list

# List activities and services
> android hooking list activities
> android hooking list services

# Search for classes related to IoT
> android hooking search classes mqtt
> android hooking search classes bluetooth
> android hooking search classes encrypt

# Dump shared preferences (often contains tokens)
> android hooking search classes SharedPreferences
> env  # Show app data directories

# Hook a specific method
> android hooking watch class com.vendor.iot.api.DeviceController
```

## 4. iOS IoT App Analysis

### 4.1 iOS Static Analysis
```bash
# Decrypt IPA from jailbroken device
# Using frida-ios-dump
python3 dump.py com.vendor.iot.app

# Extract and analyze
unzip decrypted.ipa -d ipa_contents/
# Binary is in: ipa_contents/Payload/App.app/

# Search for secrets in binary
strings ipa_contents/Payload/App.app/AppBinary | grep -i "api\|key\|secret\|password\|token\|mqtt"

# Analyze with class-dump
class-dump ipa_contents/Payload/App.app/AppBinary > classes.h

# Check for transport security exceptions
cat ipa_contents/Payload/App.app/Info.plist | grep -A10 "NSAppTransportSecurity"

# Search for embedded certificates
find ipa_contents/ -name "*.cer" -o -name "*.pem" -o -name "*.p12" -o -name "*.der"
```

## 5. Local Data Storage Analysis

### 5.1 Android Data Extraction
```bash
# Access app data (rooted device or debuggable app)
adb shell run-as com.vendor.iot.app

# Shared Preferences (XML - often contains tokens, settings)
adb shell cat /data/data/com.vendor.iot.app/shared_prefs/*.xml

# SQLite databases
adb pull /data/data/com.vendor.iot.app/databases/
sqlite3 app_database.db ".tables"
sqlite3 app_database.db "SELECT * FROM users;"
sqlite3 app_database.db "SELECT * FROM devices;"
sqlite3 app_database.db "SELECT * FROM tokens;"

# Check for unencrypted sensitive data
adb shell cat /data/data/com.vendor.iot.app/files/*
adb shell cat /sdcard/Android/data/com.vendor.iot.app/*

# Keystore analysis
keytool -list -v -keystore debug.keystore -storepass android
```

## 6. Hands-On Lab: IoT Mobile App Pentest

### Exercise Checklist
1. Download and decompile the IoT companion app
2. Search for hardcoded API keys, URLs, and credentials
3. Identify cloud API endpoints and MQTT broker details
4. Set up traffic interception (bypass cert pinning if needed)
5. Analyze BLE communication between app and device
6. Hook encryption functions to extract keys
7. Dump local storage for tokens and cached data
8. Test API endpoints discovered from the app
9. Create proof-of-concept exploits for findings
10. Document the complete mobile attack surface

## Summary
- IoT mobile apps are treasure troves of hardcoded secrets
- Certificate pinning bypass is essential for traffic analysis
- Frida enables powerful runtime manipulation of app behavior
- Local storage often contains unencrypted tokens and credentials
- BLE and MQTT communication details are embedded in app code
- MobSF automates many static analysis tasks
- Dynamic analysis reveals encryption keys and API patterns

---
*Next: [Cloud IoT Security](cloud-iot-security.md)*
