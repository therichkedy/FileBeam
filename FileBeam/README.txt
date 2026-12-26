====================================================================
 FileBeam 1.0 - Şifreli, Çift Doğrulamalı Büyük Dosya Aktarımı
====================================================================

FileBeam, iki farklı bilgisayar arasında (aynı ağda veya internette)
büyük dosyaları şifreli ve doğrulamalı biçimde aktarmak için tek bir
Windows programıdır. Kurulum gerektirmez: FileBeam.exe'yi çift tıklayıp
çalıştırmanız yeterlidir.

Program açıldığında karşınıza iki büyük buton çıkar:
  * "DOSYA GÖNDER"  -> dosyaları seçin, port ve şifre kendiliğinden oluşur
  * "DOSYA AL"      -> gönderenin verdiği IP/port/şifreyi girip alın


--------------------------------------------------------------------
1) NASIL KULLANILIR? (ADIM ADIM)
--------------------------------------------------------------------

--- GÖNDEREN BİLGİSAYAR ---
1. FileBeam.exe'yi açın, "DOSYA GÖNDER" butonuna basın.
2. "＋ Dosya Ekle" ile göndermek istediğiniz dosyaları seçin.
   (İstediğiniz kadar dosya seçebilirsiniz; klasör seçilmez, dosya seçilir.)
3. Ekranda otomatik olarak:
     - bir ŞİFRE  (örnek:  K7QD-M2XA-P9LR)   <- isterseniz "⟳ Yeni Şifre" ile değiştirin
     - bir PORT    (örnek: 48712)             <- her seferinde rastgele seçilir
     - bağlanılacak adres (örnek: 192.168.1.25:48712)
   gösterilir. "Paralel akış" sayısı (1-8, önerilen 4) hızı belirler.
4. "🚀 Aktarımı Başlat" butonuna basın. Program portu dinlemeye başlar.
5. Alıcı bağlandıktan sonra ekranda 6 HANELİ BİR DOĞRULAMA KODU çıkar
   (örnek: 4 8 1 9 2 7). Bu kodu alıcıya söyleyin/inletin.
6. Alıcı kodu doğru girerse aktarım otomatik başlar. Ekranda ilerleme
   çubuğu, anlık hız ve kalan süre görünür.
7. Aktarım bitince alıcıdan SHA-256 bütünlük raporu alınır ve ekranda
   "Aktarım tamamlandı" yazar.

--- ALICI BİLGİSAYAR ---
1. FileBeam.exe'yi açın, "DOSYA AL" butonuna basın.
2. Gönderenin verdiği 3 bilgiyi girin:
     - Gönderenin adresi (IP):  örn. 192.168.1.25
     - Port:                    örn. 48712
     - Şifre:                   örn. K7QD-M2XA-P9LR
   (Şifrede büyük/küçük harf, boşluk ve tire fark etmez.)
3. İsterseniz "Kayıt klasörü"nü değiştirin (varsayılan: İndirilenler\FileBeam).
   Yazı kutusuna yolu elle yazabilir ya da "Gözat…" ile klasör seçebilirsiniz.
4. "📥 Bağlan ve Dosya Al" butonuna basın.
5. Gönderenin ekranında çıkan 6 haneli kodu, alıcı ekranındaki
   "Doğrulama kodu" kutusuna yazıp "Onayla ✓" düğmesine basın.
6. Aktarım otomatik başlar ve dosyalar kayıt klasörüne yazılır.

--- BÜYÜK DOSYALAR (15 GB gibi) ---
* Dosya boyutunda bir sınır yoktur; 15 GB ve daha fazlası gönderilebilir.
* ALICI bilgisayarda dosyaların sığacağı kadar boş disk alanı olmalıdır.
  Program aktarım başlamadan önce boş alanı kontrol eder; yetmezse
  "Yeterli disk alanı yok" deyip reddeder ve hiçbir dosya yazmaz.
* Aktarım sırasında diske geçici kopya yazılmaz; veri 1 MiB'lik parçalar
  hâlinde doğrudan hedef dosyaya yazılır (ekstra disk alanı gerekmez).
* 15 GB yaklaşık: yerel ağda 7-10 dakika; internette bağlantı hızına bağlı
  (50 Mbps yükleme ile ~40 dakika civarı).
* Bağlantı koparsa aktarım baştan başlatılmalıdır (kaldığı yerden devam
  özelliği yoktur). Bu yüzden büyük dosyalarda kablolu bağlantı önerilir.

--- DOSYA ADI ÇAKIŞMASI ---
Aynı ada sahip bir dosya hedef klasörde zaten varsa, üzerine yazmaz;
"dosya (1).txt" gibi yeni bir ad üretir.


--------------------------------------------------------------------
2) AYNI AĞ MI, FARKLI AĞ MI?
--------------------------------------------------------------------

AYNI AĞ (aynı ev/modemin Wi-Fi veya kablosu):
  Gönderen ekranında görünen "192.168.x.x:port" adresini kullanın.
  Hiçbir ek ayar gerekmez.

FARKLI AĞ (iki bilgisayar farklı modemlerde / biri mobil veride):
  Gönderen ekranında "İnternet adresi: <genel IP>:port" satırı görünür.
  1. Modem/router otomatik port açmayı (UPnP) destekliyorsa program bunu
     kendisi dener ve "Router'da <port> TCP portu otomatik açıldı ✓" yazar.
  2. Açılamadıysa modemin arayüzünden gönderen bilgisayarın yerel IP'sine
     TCP için o portu yönlendirmeniz (port forwarding) gerekir.
  3. Windows Güvenlik Duvarı ilk çalıştırmada sorarsa "Özel ağlar" ve
     "Ortak ağlar" için "İzin ver" deyin.
  4. Alıcı tarafında ekstra port açmaya gerek yoktur; alıcı dışarı bağlanır.
  NOT: Bazı internet sağlayıcıları (CGNAT) dışarıdan bağlantıya izin
  vermez. Bu durumda port yönlendirme de çalışmaz; aynı ağda kullanın
  veya bir VPN (ör. Tailscale/ZeroTier) üzerinden aynı sanal ağa bağlanıp
  o ağın IP'sini girin.


--------------------------------------------------------------------
3) GÜVENLİK
--------------------------------------------------------------------

* Şifreleme: AES-256-GCM. Aktarılan her parça ayrı ayrı şifrelenir ve
  doğrulanır (AEAD). Her yön (gönderen->alıcı, alıcı->gönderen) ve her
  paralel akış için ayrı anahtar türetilir; nonce sayaçla ilerler, aynı
  nonce iki kez kullanılmaz.
* Anahtar türetme: Parolanızdan scrypt (n=32768, r=8, p=1) ile ana
  anahtar üretilir. Bu, şifreyi "deneyerek bulmayı" (brute force)
  belirgin biçimde zorlaştırır.
* Karşılıklı kimlik doğrulama: El sıkışmada taraflar birbirlerine
  HMAC-SHA256 ile kanıt gönderir. Şifre yanlışsa bağlantı hiç kurulmaz
  ve hatalı denemede 1,2 saniye bekletilir.
* ÇİFT DOĞRULAMA: Şifre doğru olsa bile aktarım kendiliğinden başlamaz.
  Gönderenin ekranında rastgele 6 haneli bir kod oluşur; alıcının bu
  kodu kendi ekranına yazması gerekir. Böylece "araya giren adam"
  (man-in-the-middle) veya yanlış kişiye bağlanma riski engellenir.
* Bütünlük: Alıcı, indirdiği her dosyanın SHA-256 özetini hesaplayıp
  gönderene bildirir; gönderen ekranında özetler görünür.
* Yol güvenliği: Gelen dosya adları temizlenir (../../ gibi kaçış
  girişimleri etkisizleştirilir) ve yalnızca seçilen klasöre yazılır.
* Aktarım sırasında diske hiçbir geçici şifresiz kopya yazılmaz;
  veriler yalnızca ağ üzerinde şifreli olarak taşınır.


--------------------------------------------------------------------
4) HIZ
--------------------------------------------------------------------

* 1 MiB'lik parçalar (chunk) hâlinde gönderim.
* Paralel akış: Aynı anda 1-8 TCP bağlantısı kullanılır (varsayılan 4).
  Yüksek gecikmeli internet bağlantılarında 4-6 akış belirgin hız artışı
  sağlar.
* Sıkıştırma: Her parça zlib (seviye 1) ile sıkıştırılır; sıkışmayan
  (rastgele/zaten sıkıştırılmış) veri ham olarak gönderilir, yani boşuna
  CPU harcanmaz. Metin, kayıt dosyaları, ham veri gibi içeriklerde
  aktarım çok daha hızlı biter.
* TCP_NODELAY ve büyük soket tamponları açıktır.
* Yerel ağda test edilen hız: yaklaşık 35-60 MB/sn (diske ve ağa göre
  değişir).


--------------------------------------------------------------------
5) SIK SORULAN SORUNLAR
--------------------------------------------------------------------

S: "Bağlantı hatası: Bağlantı reddedildi" diyor.
C: Gönderenin programı açık ve "Aktarımı Başlat"a basılmış olmalı.
   IP ve portu doğru girdiğinizden emin olun. Aynı ağdaysanız
   gönderenin 192.168.x.x adresini kullanın.

S: "Şifre hatalı" diyor.
C: Şifreyi gönderenin ekranından birebir kopyalayın. Boşluk/tire ve
   büyük-küçük harf fark etmez; yine de emin olmak için "⟳ Yeni Şifre"
   ile yeni bir şifre üretip tekrar deneyin.

S: Kod kutusu açılmıyor / "Doğrulama kodu eşleşmedi" diyor.
C: Kodu, GÖNDEREN bilgisayarın ekranından okuyun (alıcının kendi
   ekranında görünen kod değildir). Kod 6 hanedir. Yanlış girilirse
   aktarım reddedilir, baştan başlatın.

S: Aktarım çok yavaş.
C: "Paralel akış" sayısını 4-6 yapın. Wi-Fi yerine kablolu bağlantı
   kullanın. Gönderen ve alıcı aynı ağdaysa aynı ağı seçin.

S: İnternet üzerinden bağlanamıyorum.
C: Gönderen ekranındaki "İnternet adresi" satırını kullanın. Router'da
   port yönlendirmesi (TCP) gerekebilir. CGNAT varsa VPN ile aynı sanal
   ağa katılın.

S: "cryptography kütüphanesi bulunamadı" hatası.
C: Bu yalnızca .py kaynağını Python ile çalıştırırken olur:
   pip install cryptography
   (FileBeam.exe bu kütüphaneyi içinde taşır, kurulum gerekmez.)

S: Aynı ada sahip dosya zaten var.
C: Program otomatik olarak "dosya (1).txt" gibi yeni bir ad üretir;
   mevcut dosyanın üzerine yazmaz.

S: Arkadaşımın antivirüsü "virüs var" diyor (Trojan:Win32/Wacatac.C!ml).
C: Bu bilinen bir YANLIŞ POZİTİFTİR. Ayrıntılar için 6. bölüme bakın.


--------------------------------------------------------------------
6) ANTİVİRÜS UYARISI (YANLIŞ POZİTİF) HAKKINDA
--------------------------------------------------------------------

FileBeam.exe, Python programının PyInstaller ile tek dosyaya paketlenmiş
hâlidir. İmzasız (dijital sertifikası olmayan) ve yeni derlenmiş böyle
exe'ler Windows Defender'da sık sık "Trojan:Win32/Wacatac.C!ml" gibi bir
uyarıya takılır. Bu isimdeki "!ml" eki, tespitin makine öğrenimiyle
yapıldığını (gerçek bir imza bulunmadığını) gösterir. PyInstaller ile
üretilen programlarda bu, yıllardır bilinen bir sorundur.

Programda virüs yoktur; kanıt ve doğrulama yolları:

1. KAYNAK KOD: "KAYNAK\filebeam.py" açılıp okunabilir. Program dışarıya
   veri göndermez; yalnızca sizin seçtiğiniz portu dinler ve sizin
   seçtiğiniz adrese bağlanır.

2. SHA-256 DOĞRULAMASI: Bu klasördeki FileBeam.exe dosyasının özeti:
      6D727F746D8BD2744560BCF70A55DEA7D0F987E9BC05CF31C2AC8810B029A96D
   Arkadaşınız kendi bilgisayarında komut isteminde (cmd):
      certutil -hashfile FileBeam.exe SHA256
   yazdığında aynı satır çıkıyorsa dosya değiştirilmemiş demektir.

3. VIRUSTOTAL: exe'yi https://www.virustotal.com adresine yükleyip
   sonuç bağlantısını paylaşın; 70'e yakın antivirüs motorundan kaçının
   "temiz" dediği görülür.

4. MICROSOFT'A BİLDİRİM: https://www.microsoft.com/en-us/wdsi/filesubmission
   adresinden "yanlış pozitif" olarak gönderilirse tespit birkaç gün
   içinde kaldırılır (ücretsiz).

5. ANTİVİRÜSÜ ATLATMAK İSTEMEYENLER İÇİN: exe'yi hiç çalıştırmadan,
   Python kurulu bilgisayarda kaynak koddan çalıştırabilirsiniz:
       pip install cryptography
       python filebeam.py

6. Kendi bilgisayarınızda Defender dosyayı yine de silerse:
   Ayarlar > Gizlilik ve güvenlik > Windows Güvenliği > Virüs ve tehdit
   koruması > "Dışlamalar ekle" > FileBeam klasörünü seçin.


--------------------------------------------------------------------
7) DOSYALAR / TEKNİK
--------------------------------------------------------------------

FileBeam.exe     : Programın tamamı (Windows 64-bit, tek dosya, ~17 MB).
README.txt       : Bu dosya.
KAYNAK\          : Kaynak kod ve testler:
  filebeam.py      - Programın Python kaynağı
  filebeam.ico     - EXE simgesi
  filebeam_icon.png- Pencere simgesi
  version_info.txt - EXE sürüm bilgileri
  test_core.py     - Temel doğrulama / yanlış şifre / yanlış kod testleri
  test_gui_e2e.py  - Arayüz uçtan uca test (gönderen tarafı)
  test_gui_e2e_recv.py - Arayüz uçtan uca test (alıcı tarafı)
  test_perf.py     - Büyük dosya hız testi
  test_streams.py  - Paralel akış hız karşılaştırması
  test_1gb.py      - 1 GB'lık bütünlük testi

Gerekli ortam (yalnızca kaynaktan çalıştırmak için): Python 3.10+,
cryptography (pip install cryptography). tkinter standart gelir.

Kaynaktan çalıştırma:   python filebeam.py
EXE'yi yeniden derleme:  pip install pyinstaller
  pyinstaller --onefile --windowed --name FileBeam --icon filebeam.ico ^
              --version-file version_info.txt filebeam.py
