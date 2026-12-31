"""What the typosquat watches look for in the text of a website, in languages other than English
(typosquat_sites.py has the English words, and the older German, Spanish, French, Italian and
Portuguese ones about articles).

The tables hold plain words and phrases, not regular expressions. pattern() turns one into a pattern
for text that went through fold(), and folds the words the same way: fold() replaces Cyrillic and Greek
letters that look like Latin ones, so a Russian word in a plain regular expression never matches.

    word    the whole word
    word*   also with an ending ("поддерж*": поддержка, поддерживает)
    a~b     a, then b at most 30 characters later in the same sentence

In scripts that don't put spaces between words, or attach particles to them (Chinese, Japanese, Korean,
Thai, Arabic, Hebrew, Hindi), a word also counts inside a longer one.

Only add phrases that clearly mean the same as the English ones: a match can publicly mark a website as
malicious. A language that isn't in here is still covered by every check that doesn't read text."""

import re
import unicodedata

from typosquat_watch import fold

SPACED_SCRIPTS = ("LATIN", "CYRILLIC", "GREEK")

# Labels of download links and buttons
DOWNLOAD = {
    "de": "herunterladen|runterladen", "fr": "télécharg*|telecharg*", "es": "descarga*", "it": "scarica*",
    "pt": "baixar|baixe|descarregar|transferir", "nl": "downloaden|ophalen", "pl": "pobierz|pobieranie|ściągnij",
    "cs": "stáhnout|stáhněte|stažení", "sk": "stiahnuť|stiahnite|stiahnutie", "sl": "prenesi|prenesite|prenos",
    "ro": "descarcă|descărca*|descarca*", "hu": "letöltés*|letölt*", "fi": "lataa|lataus|lataukset",
    "sv": "ladda ner|ladda ned|hämta", "nb": "last ned|nedlasting*", "da": "hent", "tr": "indir|indirin|indirme*",
    "ru": "скачать|скачайте|скачивани*|загрузить", "uk": "завантажити|завантажте|завантаження|скачати",
    "bg": "изтегли|изтеглете|изтегляне|свали|свалете|сваляне", "el": "λήψη|λήψεις|κατεβάστε",
    "ar": "تحميل|تنزيل", "he": "הורדה|הורד", "hi": "डाउनलोड", "th": "ดาวน์โหลด", "vi": "tải về|tải xuống",
    "id": "unduh*", "zh": "下载|下載", "ja": "ダウンロード", "ko": "다운로드|내려받기",
}

# A fake human check ("verify you are human", "I'm not a robot"); it only counts together with RUN_COMMAND
HUMAN_CHECK = {
    "de": "kein roboter|dass sie ein mensch sind|dass du ein mensch bist|sie menschlich sind|menschliche überprüfung",
    "fr": "pas un robot|êtes humain|êtes un humain|êtes bien humain|vérification humaine",
    "es": "no soy un robot|no eres un robot|eres humano|es humano|es un ser humano|verificación humana",
    "it": "non sono un robot|non sei un robot|sei umano|sei un essere umano|verifica umana",
    "pt": "não sou um robô|não é um robô|você é humano|é humano|verificação humana",
    "nl": "geen robot|een mens bent|menselijke verificatie",
    "pl": "nie jestem robotem|nie jesteś robotem|jesteś człowiekiem|weryfikacja człowieka",
    "cs": "nejsem robot|nejste robot|jste člověk", "sk": "nie som robot|nie ste robot|ste človek",
    "sl": "nisem robot|niste robot|ste človek", "ro": "nu sunt robot|nu sunt un robot|nu ești robot|ești om|sunteți om",
    "hu": "nem vagyok robot|hogy ön ember|hogy ember vagy", "fi": "en ole robotti|et ole robotti|olet ihminen",
    "sv": "inte en robot|är en människa|är människa", "nb": "ikke en robot|er et menneske", "da": "ikke en robot|er et menneske",
    "tr": "robot değilim|robot olmadığınızı|insan olduğunuzu|insan doğrulaması",
    "ru": "я не робот|вы не робот|что вы человек|проверка на робота", "uk": "я не робот|ви не робот|що ви людина",
    "bg": "не съм робот|не сте робот|че сте човек", "el": "δεν είμαι ρομπότ|δεν είστε ρομπότ|είστε άνθρωπος",
    "ar": "لست روبوت|أنك إنسان|أنك بشري", "he": "אני לא רובוט|איני רובוט|שאתה אנושי",
    "hi": "रोबोट नहीं हूँ|रोबोट नहीं हूं|आप मानव हैं|आप इंसान हैं", "th": "ไม่ใช่หุ่นยนต์|ไม่ใช่โปรแกรมอัตโนมัติ|เป็นมนุษย์",
    "vi": "không phải là robot|không phải là người máy|bạn là con người|bạn là người thật",
    "id": "bukan robot|adalah manusia|anda manusia|verifikasi manusia",
    "zh": "不是机器人|不是機器人|是真人|是人类|是人類|人机验证|人機驗證", "ja": "ロボットではありません|ロボットではない|人間であること",
    "ko": "로봇이 아닙니다|로봇이 아님|사람인지 확인|사람임을 확인",
}

# Telling visitors to run what's on the clipboard: open or paste into a terminal, or the keys for it
RUN_COMMAND = {
    "de": "terminal öffnen|öffne das terminal|öffnen sie das terminal|öffne terminal|ins terminal|in das terminal|strg + v",
    "fr": "ouvrez le terminal|ouvrir le terminal|ouvre le terminal|dans le terminal|collez~terminal",
    "es": "abre la terminal|abra la terminal|abre el terminal|abra el terminal|abrir terminal|pega~terminal|pegue~terminal",
    "it": "apri il terminale|aprire il terminale|apri terminale|incolla~terminale",
    "pt": "abra o terminal|abrir o terminal|cole~terminal", "nl": "open de terminal|terminal openen|plak~terminal",
    "pl": "otwórz terminal|wklej~terminal*", "cs": "otevřete terminál|vložte~terminál*", "sk": "otvorte terminál|vložte~terminál*",
    "sl": "odprite terminal|prilepite~terminal*", "ro": "deschide terminalul|deschideți terminalul|lipește~terminal*",
    "hu": "nyissa meg a terminált|nyisd meg a terminált|illessze be~terminál*", "fi": "avaa pääte|avaa terminaali|liitä~pääte*",
    "sv": "öppna terminalen|klistra in~terminal*", "nb": "åpne terminalen|åpne terminal|lim inn~terminal*",
    "da": "åbn terminalen|åbn terminal|indsæt~terminal*", "tr": "terminali açın|terminali aç|terminale yapıştır*",
    "ru": "откройте терминал|вставьте~терминал*", "uk": "відкрийте термінал|вставте~термінал*",
    "bg": "отворете терминала|отворете терминал|поставете~терминал*", "el": "ανοίξτε το τερματικό|επικολλήστε~τερματικό",
    "ar": "افتح الطرفية|افتح terminal|الصق~terminal", "he": "פתח את הטרמינל|פתחו את הטרמינל|הדבק~טרמינל",
    "hi": "टर्मिनल खोलें|टर्मिनल में पेस्ट", "th": "เปิดเทอร์มินัล|เปิด terminal|วาง~terminal",
    "vi": "mở terminal|dán~terminal", "id": "buka terminal|tempel~terminal",
    "zh": "打开终端|開啟終端|打開終端|打开 terminal|粘贴到终端|貼到終端|貼上到終端", "ja": "ターミナルを開|ターミナルに貼り付け|ターミナルにペースト",
    "ko": "터미널을 열|터미널 열기|터미널에 붙여",
}

# A crypto wallet's recovery phrase. Not "recovery key": FileVault has one too
WALLET_PHRASE = {
    "de": "seed-phrase|wiederherstellungsphrase", "fr": "phrase de récupération|phrase secrète",
    "es": "frase semilla|frase de recuperación|frase secreta", "it": "frase seme|frase di recupero|frase segreta",
    "pt": "frase semente|frase de recuperação|frase secreta", "nl": "seed-phrase|herstelzin", "pl": "fraza odzyskiwania|frazę odzyskiwania|fraza seed",
    "cs": "obnovovací fráze|obnovovací frázi", "sk": "obnovovacia fráza|obnovovaciu frázu", "ro": "frază de recuperare|fraza de recuperare",
    "hu": "helyreállítási kifejezés*", "fi": "palautuslause*", "sv": "återställningsfras*", "nb": "gjenopprettingsfrase*",
    "da": "gendannelsessætning*", "tr": "kurtarma ifadesi|kurtarma kelimeleri|tohum ifadesi",
    "ru": "сид-фраз*|сид фраз*|seed-фраз*|мнемоническ*~фраз*|фраза восстановления|фразу восстановления",
    "uk": "сид-фраз*|seed-фраз*|фраза відновлення|фразу відновлення", "bg": "фраза за възстановяване",
    "el": "φράση ανάκτησης", "ar": "عبارة الاسترداد|العبارة السرية", "vi": "cụm từ khôi phục|cụm từ bí mật", "id": "frasa pemulihan|frasa benih",
    "zh": "助记词|助記詞|恢复短语|恢復短語", "ja": "シードフレーズ|リカバリーフレーズ|ニーモニック", "ko": "시드 구문|시드 문구|복구 구문|니모닉",
}

# The password of a downloaded archive
ARCHIVE_PASSWORD = {
    "de": "archivpasswort|archiv-passwort|zip-passwort|rar-passwort|passwort für das archiv|passwort zum entpacken",
    "fr": "mot de passe de l'archive|mot de passe du zip|mot de passe du rar|mot de passe pour extraire",
    "es": "contraseña del zip|contraseña del rar|contraseña para descomprimir|contraseña para extraer",
    "it": "password dell'archivio|password per estrarre|password dello zip|password del rar",
    "pt": "senha do zip|senha do rar|senha para extrair|senha para descompactar|palavra-passe do zip",
    "nl": "archiefwachtwoord|zip-wachtwoord|wachtwoord voor het archief", "pl": "hasło do archiwum|hasło do rozpakowania",
    "cs": "heslo k archivu", "sk": "heslo k archívu", "sl": "geslo za arhiv", "ro": "parola arhivei|parola pentru arhivă",
    "hu": "archívum jelszava|kicsomagolási jelszó", "fi": "arkiston salasana", "sv": "lösenord till arkivet|lösenord för arkivet",
    "nb": "passord til arkivet|passord for arkivet", "da": "adgangskode til arkivet", "tr": "arşiv şifresi|zip şifresi|rar şifresi",
    "ru": "пароль от архива|пароль к архиву|пароль на архив|пароль архива|пароль для архива|пароль для распаковки",
    "uk": "пароль до архіву|пароль від архіву|пароль архіву", "bg": "парола за архива|паролата за архива|парола на архива",
    "el": "κωδικός αρχείου zip|κωδικός για αποσυμπίεση", "ar": "كلمة سر فك الضغط|كلمة مرور فك الضغط|باسورد فك الضغط",
    "vi": "mật khẩu giải nén", "id": "kata sandi arsip|password ekstrak|kata sandi ekstrak",
    "zh": "解压密码|解壓密碼|解压码|解壓縮密碼|压缩包密码", "ja": "解凍パスワード|展開パスワード|解凍用パスワード",
    "ko": "압축 비밀번호|압축 암호|압축 해제 비밀번호|압축 해제 암호|압축비번",
}

# "Your browser is out of date", "update your browser to continue"
FAKE_UPDATE = {
    "de": "browser ist veraltet|browser ist nicht mehr aktuell|aktualisieren sie ihren browser, um|aktualisiere deinen browser, um",
    "fr": "navigateur est obsolète|navigateur n'est pas à jour|navigateur n'est plus à jour|mettez à jour votre navigateur pour",
    "es": "navegador está desactualizado|navegador está obsoleto|actualice su navegador para|actualiza tu navegador para",
    "it": "browser non è aggiornato|browser è obsoleto|aggiorna il browser per|aggiorna il tuo browser per",
    "pt": "navegador está desatualizado|atualize seu navegador para|atualize o seu navegador para",
    "nl": "browser is verouderd|werk uw browser bij om|werk je browser bij om", "pl": "przeglądarka jest nieaktualna|przeglądarka jest przestarzała|zaktualizuj przeglądarkę, aby",
    "cs": "prohlížeč je zastaralý|aktualizujte prohlížeč, abyste", "sk": "prehliadač je zastaraný|prehliadač je zastaralý",
    "sl": "brskalnik je zastarel", "ro": "browserul este învechit|browserul dvs. este învechit|browserul tău este învechit",
    "hu": "böngészője elavult|böngésződ elavult", "fi": "selaimesi on vanhentunut", "sv": "webbläsare är föråldrad|webbläsare är inaktuell",
    "nb": "nettleseren din er utdatert", "da": "browser er forældet", "tr": "tarayıcınız güncel değil|tarayıcınızın süresi dolmuş",
    "ru": "браузер устарел|версия браузера устарела|обновите браузер, чтобы", "uk": "браузер застарів|оновіть браузер, щоб",
    "bg": "браузърът ви е остарял|браузър е остарял", "el": "πρόγραμμα περιήγησής σας είναι παλιό",
    "ar": "متصفحك قديم", "he": "הדפדפן שלך אינו מעודכן|הדפדפן שלך מיושן", "vi": "trình duyệt của bạn đã lỗi thời", "id": "browser anda sudah usang|peramban anda sudah usang",
    "zh": "浏览器版本过低|浏览器已过期|浏览器已过时|瀏覽器版本過舊|瀏覽器已過期", "ja": "ブラウザが古くなっています|ブラウザは最新ではありません",
    "ko": "브라우저가 오래되었습니다|브라우저가 최신 버전이 아닙니다",
}

# Domains offered for sale
FOR_SALE = {
    "de": "domain zu verkaufen|domain steht zum verkauf|domain ist zu verkaufen|diese domain kaufen",
    "fr": "domaine est à vendre|domaine à vendre|acheter ce domaine|achetez ce domaine", "es": "dominio está en venta|dominio está a la venta|dominio en venta|comprar este dominio|compre este dominio",
    "it": "dominio è in vendita|dominio in vendita|acquista questo dominio", "pt": "domínio está à venda|domínio à venda|comprar este domínio|compre este domínio",
    "nl": "domeinnaam is te koop|domein is te koop|domein te koop|domeinnaam te koop", "pl": "domena jest na sprzedaż|domena na sprzedaż|kup tę domenę",
    "cs": "doména je na prodej|doména na prodej", "sk": "doména je na predaj|doména na predaj", "sl": "domena je naprodaj|domena naprodaj",
    "ro": "domeniu este de vânzare|domeniu de vânzare", "hu": "domain eladó|domain név eladó", "fi": "verkkotunnus on myytävänä|verkkotunnus myytävänä",
    "sv": "domänen är till salu|domän till salu|domänen säljs", "nb": "domenet er til salgs|domene til salgs", "da": "domænet er til salg|domæne til salg",
    "tr": "alan adı satılıktır|alan adı satılık|domain satılık", "ru": "домен продается|домен продаётся|продажа домена|купить этот домен", "uk": "домен продається|купити цей домен",
    "bg": "домейнът се продава|домейн се продава|домейн за продажба", "el": "domain πωλείται", "ar": "النطاق للبيع", "vi": "tên miền này đang được bán|tên miền đang được rao bán", "id": "domain ini dijual",
    "zh": "域名出售|域名正在出售|域名可转让|域名转让|購買此網域|網域出售|网域出售", "ja": "ドメインは販売中|ドメイン販売中|ドメインを購入", "ko": "도메인을 판매|도메인 판매 중",
}

# Pages without content yet. Only phrases about the page itself: a plain "soon" is in many texts
PLACEHOLDER = {
    "de": "seite im aufbau|website im aufbau|webseite im aufbau|hier entsteht", "fr": "site en construction|page en construction|site en maintenance",
    "es": "sitio en construcción|página en construcción|web en construcción", "it": "sito in costruzione|pagina in costruzione",
    "pt": "site em construção|página em construção", "nl": "website in aanbouw|site in aanbouw|pagina in aanbouw", "pl": "strona w budowie",
    "cs": "stránky ve výstavbě|stránka ve výstavbě|web ve výstavbě", "sk": "stránka vo výstavbe|web vo výstavbe", "sl": "stran v izdelavi|stran je v izdelavi",
    "ro": "site în construcție|pagină în construcție", "hu": "oldal fejlesztés alatt|az oldal fejlesztés alatt", "fi": "sivusto rakenteilla|sivu rakenteilla",
    "sv": "sidan är under uppbyggnad|sida under uppbyggnad", "nb": "siden er under oppbygging|side under oppbygging", "da": "siden er under opbygning|side under opbygning",
    "tr": "sitemiz yapım aşamasında|site yapım aşamasında", "ru": "сайт в разработке|сайт находится в разработке", "uk": "сайт у розробці|сайт в розробці", "bg": "сайтът е в процес на изграждане|сайт в процес на изграждане",
    "el": "ιστοσελίδα υπό κατασκευή|σελίδα υπό κατασκευή", "ar": "الموقع تحت الإنشاء|الموقع قيد الإنشاء", "he": "האתר בבנייה|אתר בבניה", "vi": "trang web đang được xây dựng", "id": "situs dalam pengembangan",
    "th": "เว็บไซต์อยู่ระหว่างการปรับปรุง", "zh": "网站建设中|網站建置中|网站正在建设", "ja": "サイトは準備中|サイト準備中|サイトは工事中", "ko": "사이트 준비 중|사이트 준비중|홈페이지 준비중",
}

# "Page not found", in a page's title or heading. Always with the word for page or address: a guide may
# well be titled "disk not found"
NOT_FOUND = {
    "de": "seite nicht gefunden|seite wurde nicht gefunden|seite konnte nicht gefunden|seite existiert nicht|seite nicht vorhanden",
    "fr": "page introuvable|page non trouvée|page n'existe pas|page n'a pas été trouvée", "es": "página no encontrada|página no existe|no se encontró la página|no se encuentra la página|no se ha encontrado la página",
    "it": "pagina non trovata|pagina non esiste|pagina inesistente", "pt": "página não encontrada|página não existe|página não foi encontrada",
    "nl": "pagina niet gevonden|pagina bestaat niet", "pl": "nie znaleziono strony|strona nie istnieje|strona nie została znaleziona|strony nie znaleziono",
    "cs": "stránka nenalezena|stránka nebyla nalezena|stránka neexistuje", "sk": "stránka nenájdená|stránka nebola nájdená|stránka neexistuje", "sl": "strani ni mogoče najti|stran ni najdena|stran ne obstaja",
    "ro": "pagina nu a fost găsită|pagină negăsită|pagina nu există", "hu": "az oldal nem található|oldal nem található", "fi": "sivua ei löydy|sivua ei löytynyt",
    "sv": "sidan hittades inte|sidan kunde inte hittas|sidan finns inte", "nb": "siden ble ikke funnet|siden finnes ikke|fant ikke siden", "da": "siden blev ikke fundet|siden findes ikke|siden kunne ikke findes",
    "tr": "sayfa bulunamadı|sayfa mevcut değil", "ru": "страница не найдена|страница не существует|страницы не существует", "uk": "сторінку не знайдено|сторінка не знайдена|сторінка не існує", "bg": "страницата не е намерена|страницата не съществува|страницата не беше намерена",
    "el": "σελίδα δεν βρέθηκε|σελίδα δεν υπάρχει", "ar": "الصفحة غير موجودة|لم يتم العثور على الصفحة", "he": "הדף לא נמצא|העמוד לא נמצא", "hi": "पृष्ठ नहीं मिला|पेज नहीं मिला", "th": "ไม่พบหน้า|ไม่พบหน้านี้",
    "vi": "không tìm thấy trang|trang không tồn tại", "id": "halaman tidak ditemukan", "zh": "页面未找到|页面不存在|找不到页面|找不到该页面|找不到頁面|頁面不存在|找不到此頁|网页不存在",
    "ja": "ページが見つかりません|ページは見つかりません|ページが存在しません|ページは存在しません", "ko": "페이지를 찾을 수 없|페이지가 존재하지 않|존재하지 않는 페이지",
}

# A page that says it's unofficial or not affiliated with the original project
UNOFFICIAL = {
    "de": "inoffiziell*|nicht offiziell*|kein offizielle*", "fr": "non officiel*|non affilié*|pas affilié*|n'est pas officiel*",
    "es": "no oficial*|no es oficial|no afiliad*|no está afiliad*|sin afiliación", "it": "non ufficial*|non affiliat*|non è affiliat*",
    "pt": "não oficia*|nao oficia*|não afiliad*|não é afiliad*|sem afiliação", "nl": "onofficieel|onofficiële|niet officieel|niet-officiële|niet gelieerd",
    "pl": "nieoficjaln*|niepowiązan*|nie jest powiązan*", "cs": "neoficiáln*", "sk": "neoficiáln*", "sl": "neuradn*", "ro": "neoficial*|nu este afiliat*",
    "hu": "nem hivatalos*", "fi": "epäviralli*", "sv": "inofficiell*", "nb": "uoffisiell*", "da": "uofficiel*", "tr": "resmi olmayan|resmi değil*|gayriresmi|gayri resmi",
    "ru": "неофициальн*|не аффилирован*", "uk": "неофіційн*", "bg": "неофициал*", "el": "ανεπίσημ*",
    "ar": "غير رسمي|غير تابع", "he": "לא רשמי|בלתי רשמי", "hi": "अनौपचारिक|अनाधिकारिक", "th": "ไม่เป็นทางการ", "vi": "không chính thức", "id": "tidak resmi|tidak berafiliasi",
    "zh": "非官方|无关联|無關聯|没有关联|沒有關聯|没有任何关联", "ja": "非公式|提携していません", "ko": "비공식",
}

# "fork"
FORK = {"ru": "форк*", "bg": "разклонение", "zh": "分支|复刻|復刻", "ja": "フォーク", "ko": "포크"}

# -------------------------------------------------------------- articles --
# For t2_claim() and false_claim(). A claim word needs its language's negations in EXCLUDED: a sentence
# containing one is never a claim, whatever its language ("nu" isn't in it: Romanian for "not", but Dutch and
# Swedish for "now"). Adjectives for "unsupported" don't match the claim words (they start
# with a negation, "nepodporovaný"), and only leave a sentence out where they can't be told apart.

# Words that claim support or a new capability
SUPPORT_CLAIM = {
    "nl": "ondersteun*|voegt~toe", "pl": "obsług*|wspiera*|wsparci*|kompatybilny|kompatybilne|dodaje|dodał*|dodan*",
    "cs": "podpor*|kompatibilní|přidává|přidal*|přidán*", "sk": "podpor*|kompatibilný|kompatibilné|pridáva|pridal*|pridan*", "sl": "podpir*|podpor*|združljiv|združljivi|dodaja|dodal*",
    "ro": "acceptă|adaugă|adăugat*", "hu": "támogat*|kompatibilis|hozzáad*", "fi": "tuke*|tuki|tuen|yhteensopiva|yhteensopivia",
    "sv": "stöd*|kompatibel|kompatibla|lägger till", "nb": "støtte*|kompatibel|kompatible|legger til", "da": "understøtte*|tilføjer", "tr": "destekl*|desteğ*|desteg*|uyumlu|ekliyor|ekledi",
    "ru": "поддерж*|совместим|совместима|совместимы|добавля*|добавил*|добавлен*", "uk": "підтрим*|сумісний|сумісні|додає|додав|додано", "bg": "поддърж*|поддръжк*|съвместим|съвместими|добавя|добави",
    "zh": "支持|支援|新增", "ja": "対応|サポート|追加", "ko": "지원|추가",
}

# Words that negate a claim or leave something out
EXCLUDED = {
    "nl": "niet|geen|zonder|behalve|uitgezonderd|uitgesloten|nooit", "pl": "nie|bez|oprócz|wyjątkiem|wyklucz*|nigdy|brak",
    "cs": "nepodporuj*|nejsou|není|nebud*|nelze|nefunguj*|bez|kromě|vyjma|nikdy", "sk": "nepodporuj*|nie|nebud*|nemožno|nefunguj*|bez|okrem|nikdy", "sl": "ne|ni podpr*|ni združljiv*|ni mogoče|ni na voljo|niso|brez|razen|nikoli",
    "ro": "nu este|nu sunt|nu are|nu mai|nu oferă|nu poate|nu funcționează|nu suportă|nu acceptă|fără|excepția|niciodată|exclus*", "hu": "nem|sem|nincs*|kivéve|nélkül|soha|kizár*", "fi": "ei|eivät|ilman|paitsi|ottamatta|koskaan",
    "sv": "inte|ej|utan|förutom|utom|aldrig|ingen|inget|inga", "nb": "ikke|uten|bortsett|unntatt|aldri|ingen", "da": "uden|undtagen|bortset|aldrig",
    "tr": "değil*|yok|hariç|olmadan|dışında|desteklemiyor*|desteklenmiyor*|desteklemez|desteklenmez|desteklemeyen|desteklenmeyen*|asla",
    "ru": "не|нет|без|кроме|исключ*|никогда", "uk": "не|немає|без|крім|окрім|виключ*|ніколи", "bg": "не|няма|без|освен|изключ*|никога",
    "zh": "不|没有|沒有|无法|無法|未|除外|除了", "ja": "ない|ません|なし|非対応|未対応|対象外|除く|除き|除外", "ko": "않|없|미지원|제외|불가|못|안 되|안 됩|안되|안됩",
}

# Correction notes
RETRACTED = {
    "nl": "oorspronkelijk|rectificatie|gecorrigeerd|ten onrechte", "pl": "pierwotnie|sprostowanie|błędnie", "cs": "původně|oprava|mylně", "sk": "pôvodne|oprava|mylne", "sl": "prvotno|popravek|pomotoma",
    "ro": "inițial|corectat*|corecție|eronat", "hu": "eredetileg|helyesbít*|tévesen", "fi": "alun perin|korjaus|korjattu|virheellisesti", "sv": "ursprungligen|rättelse|felaktigt", "nb": "opprinnelig|rettelse|feilaktig",
    "da": "oprindelig*|fejlagtigt", "tr": "düzeltme|yanlışlıkla", "ru": "первоначально|исправлен*|ошибочно", "uk": "спочатку|виправлен*|помилково", "bg": "първоначално|поправка|коригиран*|погрешно",
    "zh": "更正|勘误|勘誤|最初", "ja": "訂正|誤って|当初", "ko": "정정|잘못|당초",
}

# "runs", "lets you install"
RUN_CLAIM = {
    "nl": "draait|installeren|werkt op", "pl": "uruchamia*|uruchomi*|działa|zainstalow*", "cs": "spustit|funguje|nainstalovat", "sk": "spustiť|funguje|nainštalovať", "ro": "rulează|instalează|instalarea",
    "sv": "kör|installera", "nb": "kjører|installere", "da": "kører", "tr": "çalıştır*|yükle*", "ru": "запуска*|запустить|работает|установить|установку", "uk": "запуска*|запустити|працює|встановити", "bg": "работи|инсталира*",
    "zh": "运行|運行|執行|安装|安裝", "ja": "動作|インストール", "ko": "실행|설치",
}

# Where a sentence turns to something else
CLAUSE_BREAK = {
    "nl": "maar|terwijl", "pl": "ale|jednak", "cs": "ale|však", "sk": "ale|však", "sl": "vendar|ampak", "ro": "însă", "fi": "mutta", "sv": "men", "tr": "ama|ancak",
    "ru": "но|однако", "uk": "але|однак", "bg": "но|обаче", "zh": "但|而", "ja": "しかし|一方", "ko": "하지만|그러나",
}


def _letter(char):
    """A letter as it can appear in folded text: fold() has other lookalikes for capitals ("Т" becomes t,
    "т" stays), so a word in capitals is spelled differently from the same word in lowercase."""
    if char.isspace():
        return r"\s*"
    if char == "'":
        return "['’ʼ`]"
    forms = sorted({fold(char), fold(char.upper())})
    return re.escape(forms[0]) if len(forms) == 1 else f"(?:{'|'.join(map(re.escape, forms))})"


def _word(word):
    spaced = unicodedata.name(word[0], "").startswith(SPACED_SCRIPTS)
    stem = word.endswith("*")
    letters = "".join(map(_letter, unicodedata.normalize("NFKC", word.rstrip("*"))))
    return (r"(?<!\w)" if spaced else "") + letters + (r"(?!\w)" if spaced and not stem else "")


def pattern(words, english=None):
    """The table words (see above) as one pattern for folded text, together with the pattern english."""
    found = {w for line in words.values() for w in line.split("|")}
    options = [r"[^.!?。]{0,30}?".join(map(_word, w.split("~"))) for w in sorted(found)]
    return re.compile("|".join(([english.pattern] if english else []) + options), re.IGNORECASE)


# ------------------------------------------------------------- encodings --
# Encodings a browser would use for a page, by the name the page gives them (WHATWG's list, without rare
# ones), and what Python calls them. Names that aren't in here are ignored, as Python has "encodings"
# that are nothing of the kind.
ENCODINGS = {name: codec for codec, names in {
    "utf-8": "utf-8 utf8 unicode-1-1-utf-8", "utf-16-le": "utf-16 utf-16le", "utf-16-be": "utf-16be",
    "gb18030": "gb2312 gbk gb18030 x-gbk gb_2312-80 chinese csgb2312", "big5hkscs": "big5 big5-hkscs cn-big5 x-x-big5 csbig5",
    "cp932": "shift_jis shift-jis sjis x-sjis windows-31j ms_kanji csshiftjis", "euc_jp": "euc-jp x-euc-jp", "iso2022_jp": "iso-2022-jp",
    "cp949": "euc-kr ks_c_5601-1987 ksc5601 ksc_5601 korean windows-949 cseuckr",
    "cp1250": "windows-1250 cp1250 x-cp1250", "cp1251": "windows-1251 cp1251 x-cp1251", "cp1252": "windows-1252 cp1252 iso-8859-1 iso8859-1 latin1 us-ascii ascii",
    "cp1253": "windows-1253 cp1253", "cp1254": "windows-1254 cp1254 iso-8859-9 latin5", "cp1255": "windows-1255 cp1255", "cp1256": "windows-1256 cp1256",
    "cp1257": "windows-1257 cp1257", "cp1258": "windows-1258 cp1258", "cp874": "windows-874 tis-620 iso-8859-11", "koi8_r": "koi8-r koi8 koi", "koi8_u": "koi8-u koi8-ru",
    "iso8859_2": "iso-8859-2 iso8859-2 latin2", "iso8859_5": "iso-8859-5 iso8859-5", "iso8859_6": "iso-8859-6", "iso8859_7": "iso-8859-7 iso8859-7 greek",
    "iso8859_8": "iso-8859-8 iso-8859-8-i", "iso8859_15": "iso-8859-15 latin9", "cp866": "ibm866 cp866",
}.items() for name in names.split()}
BOMS = ((b"\xef\xbb\xbf", "utf-8-sig"), (b"\xff\xfe", "utf-16"), (b"\xfe\xff", "utf-16"))
CHARSET = re.compile(r"""charset\s*=\s*["']?\s*([\w.:-]{1,40})""", re.IGNORECASE)
META_CHARSET = re.compile(rb"""<meta\b[^>]{0,1000}?\bcharset\s*=\s*["']?\s*([\w.:-]{1,40})""", re.IGNORECASE)


def decode_page(raw, content_type=""):
    """A page's text, read with the encoding a browser would use: from its byte order mark, its Content-Type
    header or its <meta charset>, else UTF-8. Bytes that don't fit become "\ufffd"."""
    for bom, codec in BOMS:
        if raw.startswith(bom):
            return raw.decode(codec, "replace")
    said = CHARSET.search(content_type or "")
    codec = ENCODINGS.get(said.group(1).lower()) if said else None
    if not codec and "html" in (content_type or "html").lower():
        said = META_CHARSET.search(raw[:4096])
        codec = ENCODINGS.get(said.group(1).decode("ascii", "replace").lower()) if said else None
        if codec and codec.startswith("utf-16"):  # as in browsers: the tag could be read, so it isn't UTF-16
            codec = "utf-8"
    return raw.decode(codec or "utf-8", "replace")
