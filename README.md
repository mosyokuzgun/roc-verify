# Roc · Rapor doğrulama

Roc konum raporlarını doğrulayan statik sayfa: https://mosyokuzgun.github.io/roc-verify/

- Doğrulama tamamen tarayıcıda yapılır; rapor içeriği adresin `#` kısmında durur ve sunucuya gönderilmez.
- İmza: ECDSA P-256 / SHA-256, telefonun Android Keystore'unda üretilen anahtarla.
- Ham veri dosyası (`.roc.txt`) anahtarın sertifika zincirini içerir; sayfa zinciri Google donanım anahtar sertifikası köklerine kadar doğrular ve anahtarın `com.roc.app` paketine ait olduğunu kontrol eder.
- İmza yalnızca içeriğin değiştirilmediğini ve resmi uygulamada üretildiğini gösterir; konumun gerçekliğini tek başına kanıtlamaz.
