// Helps people who can't print. Asks for the printer's brand, model, firmware
// and driver version, and once they're there looks them up in printers.json:
// is this printer or version known not to work on macOS Tahoe, what can be done,
// and how is the firmware updated? (#1271)
//
// Like the panic log rule this looks at each person on their own. Everyone is
// asked and answered at most once per thread. The request is removed once it's
// answered. printers.json only has what a manufacturer or tester confirmed; for
// anything else the reply says that it isn't known.

const windowsGuide = require('./windows.js');

const LABEL = 'needs-printer-info';
const MARKER_PREFIX = '<!-- printer-bot:';

// ---- Does the text report a printing problem? -----------------------------

const PRINTER_RE = /(?<!3d[\s-])\b(?:printers?|print(?:ing)?\s+(?:jobs?|queue)|\w*drucker\w*|druckauftr\w*|impresoras?|imprimantes?|cups|airprint|laserjet|deskjet|officejet|ecotank|pixma)\b/i;
// "can't print", "won't print", "printing doesn't work", "kann nicht drucken", "no puedo imprimir"
const CANT_PRINT_RE = new RegExp([
  /\b(?:can['’]?t|cannot|can not|won['’]?t|unable to|doesn['’]?t|does not|don['’]?t|do not|didn['’]?t|not able to|refuses? to|fail(?:s|ed)? to|stopped|no longer|never)\s+(?:\w+\s+){0,2}print(?:s|ing)?\b/,
  /\bprint(?:ing|s)?\s+(?:\w+\s+){0,3}(?:fails?|failed|stuck|hangs?|broken|(?:not|n['’]t)\s+work\w*)/, /\bprinting\s+(?:doesn['’]?t|does not|isn['’]?t|is not|won['’]?t)\b/,
  /\b(?:nicht|nichts|kein\w*)\s+(?:mehr\s+)?(?:\w+\s+){0,3}(?:aus|ge)?druck(?:en|t)\b/, /\bdruck(?:en|t)\s+(?:\w+\s+){0,3}nicht/,
  /\b(?:no|nunca)\s+(?:\w+\s+){0,3}imprim\w+/, /\bimpossible\s+d['’]imprimer|\bn['’]imprime\b/,
].map(r => r.source).join('|'), 'i');
const TROUBLE_RE = /\b(?:not|n['’]t|cannot|stuck|hangs?|fail\w*|errors?|offline|issues?|problems?|broken|stopped|nicht\w*|hängt|fehler\w*|problem\w*|kaputt|no|nunca|atasca\w*|error\w*|falla\w*|detenid\w*|bloqué\w*|erreurs?)\b|\w*druckerproblem\w*|\w+n['’]t\b/i;
// "no problems", "ohne Probleme", "sin problemas", "not a printer issue"
const NO_TROUBLE_RE = /\b(?:no|without|any|ohne|keine?|sin|ningún|sans|not an?)\s+(?:\w+\s+){0,2}(?:problem\w*|issues?|errors?|trouble|fehler|error\w*|problèmes?)\b/gi;
// "prints fine now", "solved", but not "still not solved" or "not fixed"
const SOLVED_RE = /(?<!\b(?:not|n['’]t|nicht|never|no)\s+(?:\w+\s+)?)\b(?:(?:works?|prints?|printing)\s+(?:\w+\s+)?(?:now|again)|solved|fixed|resolved|(?:funktioniert|druckt|geht)\s+(?:jetzt|wieder|nun)|gelöst|behoben|ya\s+(?:funciona|imprime)|solucionado|resuelto)\b/i;

function reportsPrinter(text, ownWords) {
  const own = ownWords(text);
  if (!PRINTER_RE.test(own)) return false;
  return own.split(/(?<=[.!?])\s+|\n+/).some(sentence => {
    const s = sentence.replace(NO_TROUBLE_RE, ' ');
    return CANT_PRINT_RE.test(s) || (PRINTER_RE.test(s) && TROUBLE_RE.test(s));
  });
}

// "I don't have Windows", "no Windows PC", "how do I install Windows?", but not
// "I don't have this problem on Windows"
const NO_WINDOWS_RE = new RegExp([
  /\b(?:don['’]?t|do not|doesn['’]?t|haven['’]?t|have not|no longer)\s+(?:have|own|use|got)\s+(?:(?:a|an|any|access|to|my|own|copy|of|pc|computer|laptop|with|running|installed)\s+){0,5}windows\b/,
  /\b(?:(?:have|got|there['’]?s|there is)\s+no|without(?:\s+a)?)\s+(?:(?:access|to|pc|computer|with)\s+){0,4}windows\b/, /\bno windows\s+(?:pc|computer|laptop|machine|installed|here)\b/,
  /\bwindows\s+(?:is not|isn['’]?t|ist nicht|nicht)\s+install\w*/, /\b(?:how|wie)\b[^\n?]{0,30}\binstall\w*\b[^\n?]{0,15}\bwindows\b/,
  /\b(?:kein|keinen|ohne)\s+(?:(?:pc|computer|rechner|mit)\s+){0,3}windows\b/, /\b(?:no tengo|sin)\s+(?:(?:un|una|pc|ordenador|computadora|con)\s+){0,4}windows\b/,
].map(x => x.source).join('|'), 'i');

// After our answer: the steps didn't help, or they ask what else they can do
const NO_LUCK_RE = new RegExp([
  /\bstill\s+(?:\w+\s+){0,2}(?:not|\w*n['’]t|cannot|can not|fails?|stuck|nothing|the same|broken)\b/, /\b(?:did not|didn['’]?t|does not|doesn['’]?t|do not|don['’]?t)\s+(?:help|work|fix|print|change)\b/,
  /\b(?:nothing|none of (?:it|this|that|the steps|these|them))\s+(?:has |have )?(?:help(?:s|ed)?|work(?:s|ed)?|changed)\b/, /\bno (?:luck|success|change|difference)\b/, /\bsame (?:problem|issue|error)\b/,
  /\b(?:buy|get|need)\b[^\n?.]{0,20}\b(?:new|another|different) printer\b/, /\b(?:any other|another|what other) (?:way|options?)\b/,
  /\b(?:immer noch|weiterhin|trotzdem)\s+(?:\w+\s+){0,2}(?:nicht|nichts|kein\w*)\b/, /\b(?:hat|haben|hilft|half|funktioniert|geht|druckt)\s+(?:\w+\s+){0,3}(?:nicht|nichts)\b/, /\bnichts\s+(?:hat |davon )?(?:hat )?(?:geholfen|funktioniert)\b/,
  /\b(?:neuen|anderen) drucker\b[^\n?.]{0,20}\bkaufen\b/,
].map(x => x.source).join('|'), 'i');

// ---- Which printer is it? ---------------------------------------------------

// "L210", "DCP-7070DW", "HL-L2340DW", "PRO-1", "2720e"; no versions like 26.7.5 or Macs like iMac19,1
const MODEL_RE = /(?<![\w.,-])(?:PRO-\d{1,4}S?|(?:[A-Z]{1,4}-)?[A-Z]{0,4}\d{2,5}[A-Z]{0,6})(?![\w-]|[.,]\d)/gi;
const NOT_A_MODEL_RE = /^(?:(?:19|20)\d\d|\d{1,2}|(?:imac|macos|usb|ios|beta|alpha|win|windows|intel|i\d|m\d$|t\d$).*)$/i;
const NOT_A_PRINTER_RE = /^\S+\s+(?:\w+\s+)?(?:ssd|nvme|monitor|display|tv|laptop|notebook|pc)\b/i;
// The line of the request below, filled in
const LABEL_RE = /^[^\S\n]*[-*]*[^\S\n]*\**(?:brand(?:[^\S\n]+and[^\S\n]+model)?|printer|marke(?:[^\S\n]+und[^\S\n]+modell)?|drucker|marca(?:[^\S\n]+y[^\S\n]+modelo)?|impresora)\**[^\S\n]*:\**[^\S\n]*([^\n]*\S)/im;
const LABELLED_RE = /\b(?:printers?|\w*drucker|impresoras?|imprimante|brand|marke|marca)\b/i;

const modelsIn = text => [...text.matchAll(MODEL_RE)].map(m => m[0]).filter(m => !NOT_A_MODEL_RE.test(m));

// { brand, model }, model is null when only the brand is known; null: nothing found.
// `asked`: they're replying to the request, so "HP 2720" is a printer even without saying so.
function findPrinter(text, brands, asked) {
  let brandOnly = null;
  for (const brand of brands) {
    const re = new RegExp(`\\b(?:${[brand.names, brand.series].filter(Boolean).join('|')})(?![a-z])`, 'gi');
    const series = brand.series && new RegExp(`^(?:${brand.series})`, 'i');
    for (const line of text.split('\n')) {
      for (const hit of line.matchAll(re)) {
        const bySeries = series && series.test(hit[0]);
        // HP, Samsung or Dell may also be a monitor or an SSD
        if (brand.strict && !bySeries && !asked && !LABELLED_RE.test(line)) continue;
        // The series can be part of the model (DCP-7070DW)
        const after = line.slice(hit.index, hit.index + 80);
        if (brand.strict && !bySeries && NOT_A_PRINTER_RE.test(after)) continue;
        const [model] = modelsIn(after);
        const name = brand.name || hit[0];
        if (model) return { brand, name, model };
        brandOnly = brandOnly || { brand, name, model: null };
      }
    }
  }
  // A brand that isn't in the list
  const label = text.match(LABEL_RE);
  const other = brands.find(b => b.id === 'other');
  if (!brandOnly && label && other && modelsIn(label[1]).length) return { brand: other, name: '', model: label[1] };
  return brandOnly;
}

const VERSION = String.raw`(?:[-\s]?(?:version|versión|ver\.?|v))?\**[^\S\n]*(?:is|ist|es|[:=])?\**[^\S\n]*v?([\w.-]*\d[\w.-]*)`.replace('[-\\s]?', '(?:-|[^\\S\\n])?');
const FIRMWARE_RE = new RegExp(String.raw`\bfirmware${VERSION}`, 'gi');
const DRIVER_RE = new RegExp(String.raw`\b(?:printer[^\S\n]+)?(?:drivers?|\w*treiber|controlador|pilote)${VERSION}`, 'gi');
const NO_FIRMWARE_RE = /\bfirmware[^\n]{0,60}(?:unknown|not sure|n\/a|none|unbekannt|weiß nicht|desconocid\w*|no sé|[:=]\**\s*(?:-+|\?+)\s*$)|\b(?:don['’]?t know|can['’]?t find|cannot find|weiß|finde|no sé|no encuentro)\b[^\n]{0,40}\bfirmware/im;

// "Connection: USB", "connected over Wi-Fi", or in the same line as the printer
const CONNECTION_RE = /\b(?:usb|wi-?fi|wlan|ethernet|lan)\b/i;
const CONNECTED_RE = /\b(?:connect\w*|verb(?:indung|unden)|angeschlossen|conexión|conectad\w*|connexion|connectée?)\b/i;
const namesConnection = text => text.split('\n').some(line =>
  CONNECTION_RE.test(line.replace(/\([^)\n]*\)[^\S\n]*:/, ':')) && (CONNECTED_RE.test(line) || LABELLED_RE.test(line)));

// The newest one counts, they may have updated in the meantime
const last = (text, re) => { const all = [...text.matchAll(re)]; return all.length ? all[all.length - 1][1].replace(/[.-]+$/, '') : null; };

function details(messages, brands, { ownWords, asked = false }) {
  const texts = messages.map(m => ownWords(m, { keepCode: true }));
  let printer = null;
  // The newest message that names a model, else the brand from any of them
  for (const text of [...texts].reverse()) {
    const found = findPrinter(text, brands, asked);
    if (found && (found.model || !printer)) printer = found;
    if (printer && printer.model) break;
  }
  const all = texts.join('\n');
  return { printer, firmware: last(all, FIRMWARE_RE), driver: last(all, DRIVER_RE), noFirmware: NO_FIRMWARE_RE.test(all), connection: namesConnection(all) };
}

// ---- What is known about it? ------------------------------------------------

function lookUp(brand, model) {
  const key = model.toUpperCase().replace(/[^A-Z0-9]/g, '');
  const exact = brand.models.find(m => (m.match || []).includes(key));
  return exact || brand.models.find(m => (m.regex
    ? new RegExp(`^(?:${m.regex})$`).test(key)
    : m.match.some(name => /\d$/.test(name) && key.startsWith(name) && /^[A-Z]+$/.test(key.slice(name.length))))) || null;
}

const comparable = v => !!v && /^\d+(?:\.\d+)*$/.test(v);

// 'driver-old', 'firmware-old', 'unsupported', 'driver', 'airprint', 'unlisted' (nothing known)
// or 'listed' (known, and nothing speaks against it)
function verdict(entry, { firmware, driver }, isOlder) {
  if (!entry) return 'unlisted';
  if (entry.firmware_below && comparable(firmware) && isOlder(firmware, entry.firmware_below)) return 'firmware-old';
  if (entry.driver_below && comparable(driver) && isOlder(driver, entry.driver_below)) return 'driver-old';
  return entry.status || 'listed';
}

// ---- Replies ----------------------------------------------------------------

// What to ask for: the line to fill in and where to find it
const ASK = {
  en: {
    hi: login => `Hi @${login}, to find out why your printer doesn't print, we need to know which one it is. Please copy these lines into a reply and fill them in:`,
    more: (login, p) => `Hi @${login}, to find out why your ${p} doesn't print, we need a bit more information. Please copy this into a reply and fill it in:`,
    fields: {
      model: ['Brand and model', 'on the printer itself, for example "Epson L210" or "Brother DCP-7070DW".'],
      firmware: ['Firmware version', 'in the printer\'s own menu, or on the settings, status or network page that it can print by itself. If you can\'t find it, write "unknown".'],
      driver: ['Driver version', 'in **System Settings → Printers & Scanners**, click the printer, then **Options & Supplies**. If it says AirPrint, write that.'],
      connection: ['Connection (USB, Wi-Fi or Ethernet)'],
    },
    where: '**Where to find it**',
    end: 'I\'ll then check whether this printer is known not to work on macOS Tahoe, and tell you what to do.',
  },
  de: {
    hi: login => `Hallo @${login}, um herauszufinden, warum dein Drucker nicht druckt, müssen wir wissen, welcher es ist. Bitte kopiere diese Zeilen in eine Antwort und fülle sie aus:`,
    more: (login, p) => `Hallo @${login}, um herauszufinden, warum dein ${p} nicht druckt, brauchen wir noch ein paar Angaben. Bitte kopiere das in eine Antwort und fülle es aus:`,
    fields: {
      model: ['Marke und Modell', 'auf dem Drucker selbst, zum Beispiel „Epson L210“ oder „Brother DCP-7070DW“.'],
      firmware: ['Firmware-Version', 'im Menü des Druckers oder auf der Einstellungs-, Status- oder Netzwerkseite, die er selbst drucken kann. Falls du sie nicht findest, schreibe „unbekannt“.'],
      driver: ['Treiber-Version', 'unter **Systemeinstellungen → Drucker & Scanner** den Drucker anklicken, dann **Optionen & Füllstände**. Falls dort AirPrint steht, schreibe das.'],
      connection: ['Verbindung (USB, WLAN oder Ethernet)'],
    },
    where: '**Wo du es findest**',
    end: 'Ich prüfe dann, ob bekannt ist, dass dieser Drucker unter macOS Tahoe nicht funktioniert, und sage dir, was du tun kannst.',
  },
};

const printerName = ({ name, model }, escapeText) => escapeText(`${name} ${model}`.trim(), 60);

// What they haven't told us yet. The firmware doesn't matter for printers without firmware updates.
function missing({ printer, firmware, noFirmware, driver, connection }) {
  const model = !!(printer && printer.model);
  const entry = model ? lookUp(printer.brand, printer.model) : null;
  return [
    !model && 'model',
    !firmware && !noFirmware && !(entry && entry.no_firmware) && 'firmware',
    !driver && 'driver',
    !connection && 'connection',
  ].filter(Boolean);
}

function ask(login, info, wanted, lang, { escapeText }) {
  const t = ASK[lang];
  const fields = wanted.map(name => t.fields[name]);
  const hints = fields.filter(([, hint]) => hint);
  return [
    wanted.includes('model') ? t.hi(login) : t.more(login, printerName(info.printer, escapeText)),
    '',
    ...fields.map(([field]) => `- ${field}:`),
    '',
    ...(hints.length ? [t.where, ...hints.map(([field, hint]) => `- **${field}:** ${hint}`), ''] : []),
    t.end,
  ];
}

const TEXT = {
  en: {
    verdict: {
      unsupported: (p, e) => `The manufacturer **doesn't support the ${p} on macOS Tahoe** ([source](${e.source})). BridgePatcher can't change that, and it's the same on Macs that support Tahoe officially. It may still print with the steps below, but there's no guarantee.`,
      'driver-old': (p, e, d) => `**Your driver is older than the one for macOS Tahoe.** You have version ${d.driver}, and the manufacturer lists ${e.driver_below} for the ${p} ([source](${e.source})). Please start with step 1.`,
      'firmware-old': (p, e, d) => `**Your printer's firmware is too old for macOS Tahoe.** You have version ${d.firmware}, and the ${p} needs at least ${e.firmware_below} ([source](${e.source})). Please update the firmware first, as described below.`,
      driver: (p, e) => `The ${p} works on macOS Tahoe, but **only with the manufacturer's driver** ([source](${e.source})). Please start with step 1.`,
      airprint: (p, e) => `The ${p} is supported on macOS Tahoe **through AirPrint** ([source](${e.source})). If it's set up with an older driver, that's probably the cause, so please add it again with AirPrint.`,
      listed: (p, e) => `The manufacturer lists the ${p} for macOS Tahoe ([source](${e.source})), so it should work with the right driver${e.driver_below ? ` (${e.driver_below} or newer)` : ''}.`,
      unlisted: p => `I don't have any information on whether the ${p} works on macOS Tahoe. These steps often help:`,
    },
    hi: login => `Hi @${login}, thanks for the details!`,
    fix: '**What to do**',
    readd: 'Open **System Settings → Printers & Scanners**, Control-click the printer and choose **Reset Printing System**. This removes all printers from the list. Then add yours again, and under **Use** choose the driver you installed, or **AirPrint** if it\'s offered.',
    test: 'Print a page from TextEdit. If it gets stuck, delete the job in the print queue before you try again.',
    firmware: '**If it still doesn\'t print: update the printer\'s firmware from macOS**',
    firmwareFirst: '**Update the printer\'s firmware from macOS**',
    windows: '**If there\'s no update for macOS: use Windows**',
    windowsWhere: 'Any Windows PC will do, also a borrowed one, because the new firmware stays in the printer. If Windows is installed on your Mac, use the steps below. If it\'s still Windows 10, upgrade it first, because it\'s a security risk without security updates. Reply "How do I upgrade to Windows 11?" for the steps.',
    noWindows: 'No Windows on your Mac, and no PC to borrow? Reply "I don\'t have Windows", and I\'ll explain how to install it.',
    install: login => `Hi @${login}, you only need Windows if the manufacturer doesn't offer the firmware update for the Mac or in the printer's own menu. If you can, **use someone else's Windows PC** for it. That's much easier, and you only have to do it once, because the new firmware stays in the printer.`,
    power: 'Don\'t turn off or unplug the printer or the computer during the update, because that can break the printer.',
    last: '**If it can\'t print from Tahoe at all**',
    lastIntro: 'When no driver, AirPrint or firmware update helps, there\'s no fix on the Mac. BridgePatcher can\'t add printer support either. You still have these options:',
    lastFollowUp: login => `Hi @${login}, sorry that it still doesn't print. If you've tried all the steps above, the printer probably can't be used with Tahoe. BridgePatcher can't add printer support, but you still have these options:`,
    lastSteps: [
      '**Print from Windows 11.** Save the document as a PDF on your Mac (**File → Print → PDF → Save as PDF**), open it on a Windows 11 PC and print it there. First check on the manufacturer\'s support page that there\'s a Windows 11 driver. No PC? Reply "How do I install Windows 11?", and I\'ll explain how to install it on your Mac.',
      '**Print from Linux.** Look up your printer on [OpenPrinting](https://www.openprinting.org/printers) and on the manufacturer\'s support page. If there\'s a driver, start a Linux such as [Linux Mint](https://linuxmint.com) from a USB drive, without installing it. Then add the printer in its printer settings and print the PDF. On Macs with a T2 chip, the built-in keyboard and trackpad don\'t work in the normal Linux versions, so take another computer or a version for these Macs from [t2linux](https://wiki.t2linux.org/).',
      '**Replace the printer.** Buy one with **AirPrint**, because it needs no driver from the manufacturer. Look the exact model up in [Apple\'s AirPrint list](https://support.apple.com/102895) first. If you want to connect it over USB, ask the manufacturer whether AirPrint works over USB too.',
    ],
    lastOld: 'If the old printer still works, give it to someone who uses Windows or Linux. Otherwise, take it to an electronics recycling point. If it has saved Wi-Fi passwords, faxes or scans, reset it to its factory settings first.',
    end: 'Please tell us whether it prints now. If it doesn\'t, tell us which step failed, and whether the printer works with another computer or an older macOS.',
  },
  de: {
    verdict: {
      unsupported: (p, e) => `Der Hersteller **unterstützt den ${p} unter macOS Tahoe nicht** ([Quelle](${e.source})). BridgePatcher kann das nicht ändern, und auf Macs, die Tahoe offiziell unterstützen, ist es genauso. Mit den Schritten unten druckt er vielleicht trotzdem, garantiert ist das aber nicht.`,
      'driver-old': (p, e, d) => `**Dein Treiber ist älter als der für macOS Tahoe.** Du hast Version ${d.driver}, der Hersteller gibt für den ${p} Version ${e.driver_below} an ([Quelle](${e.source})). Bitte fange mit Schritt 1 an.`,
      'firmware-old': (p, e, d) => `**Die Firmware deines Druckers ist zu alt für macOS Tahoe.** Du hast Version ${d.firmware}, der ${p} braucht mindestens ${e.firmware_below} ([Quelle](${e.source})). Bitte aktualisiere zuerst die Firmware, wie unten beschrieben.`,
      driver: (p, e) => `Der ${p} funktioniert unter macOS Tahoe, aber **nur mit dem Treiber des Herstellers** ([Quelle](${e.source})). Bitte fange mit Schritt 1 an.`,
      airprint: (p, e) => `Der ${p} wird unter macOS Tahoe **über AirPrint** unterstützt ([Quelle](${e.source})). Falls er mit einem älteren Treiber eingerichtet ist, liegt es wahrscheinlich daran. Füge ihn dann bitte mit AirPrint neu hinzu.`,
      listed: (p, e) => `Der Hersteller führt den ${p} für macOS Tahoe auf ([Quelle](${e.source})), mit dem richtigen Treiber${e.driver_below ? ` (${e.driver_below} oder neuer)` : ''} sollte er also funktionieren.`,
      unlisted: p => `Ich habe keine Informationen dazu, ob der ${p} unter macOS Tahoe funktioniert. Diese Schritte helfen oft:`,
    },
    hi: login => `Hallo @${login}, danke für die Angaben!`,
    fix: '**Was du tun kannst**',
    readd: 'Öffne **Systemeinstellungen → Drucker & Scanner**, klicke mit gedrückter Control-Taste auf den Drucker und wähle **Drucksystem zurücksetzen**. Das entfernt alle Drucker aus der Liste. Füge deinen dann neu hinzu und wähle bei **Verwenden** den installierten Treiber oder **AirPrint**, falls es angeboten wird.',
    test: 'Drucke eine Seite aus TextEdit. Falls der Auftrag hängen bleibt, lösche ihn in der Warteliste, bevor du es noch einmal versuchst.',
    firmware: '**Falls er immer noch nicht druckt: Firmware des Druckers unter macOS aktualisieren**',
    firmwareFirst: '**Firmware des Druckers unter macOS aktualisieren**',
    windows: '**Falls es kein Update für macOS gibt: Windows verwenden**',
    windowsWhere: 'Jeder Windows-PC reicht, auch ein geliehener, denn die neue Firmware bleibt im Drucker. Falls Windows auf deinem Mac installiert ist, nimm die Schritte unten. Falls es noch Windows 10 ist, mach zuerst das Upgrade, denn ohne Sicherheitsupdates ist es ein Sicherheitsrisiko. Antworte „Wie kann ich auf Windows 11 upgraden?“, dann bekommst du die Schritte.',
    noWindows: 'Kein Windows auf deinem Mac und kein PC zum Ausleihen? Antworte „Ich habe kein Windows“, dann erkläre ich dir, wie du es installierst.',
    install: login => `Hallo @${login}, du brauchst Windows nur, wenn der Hersteller das Firmware-Update weder für den Mac noch im Menü des Druckers anbietet. Falls möglich, **nimm dafür den Windows-PC von jemand anderem**. Das ist viel einfacher und nur einmal nötig, denn die neue Firmware bleibt im Drucker.`,
    power: 'Schalte den Drucker und den Computer während des Updates nicht aus und ziehe keine Kabel ab, denn das kann den Drucker unbrauchbar machen.',
    last: '**Falls er unter Tahoe gar nicht drucken kann**',
    lastIntro: 'Wenn weder ein Treiber noch AirPrint oder ein Firmware-Update hilft, gibt es auf dem Mac keine Lösung. Auch BridgePatcher kann die Unterstützung nicht nachrüsten. Du hast aber noch diese Möglichkeiten:',
    lastFollowUp: login => `Hallo @${login}, schade, dass er immer noch nicht druckt. Falls du alle Schritte oben versucht hast, lässt sich der Drucker unter Tahoe wahrscheinlich nicht nutzen. BridgePatcher kann die Unterstützung nicht nachrüsten, aber du hast noch diese Möglichkeiten:`,
    lastSteps: [
      '**Drucke unter Windows 11.** Sichere das Dokument auf deinem Mac als PDF (**Ablage → Drucken → PDF → Als PDF sichern**), öffne es auf einem PC mit Windows 11 und drucke es dort. Prüfe vorher auf der Support-Seite des Herstellers, ob es einen Treiber für Windows 11 gibt. Kein PC? Antworte „Wie installiere ich Windows 11?“, dann erkläre ich dir, wie du es auf deinem Mac installierst.',
      '**Drucke unter Linux.** Such deinen Drucker auf [OpenPrinting](https://www.openprinting.org/printers) und auf der Support-Seite des Herstellers. Falls es einen Treiber gibt, starte ein Linux wie [Linux Mint](https://linuxmint.com) von einem USB-Stick, ohne es zu installieren. Füge dann den Drucker in den Druckereinstellungen hinzu und drucke das PDF. Auf Macs mit T2-Chip funktionieren die eingebaute Tastatur und das Trackpad in normalen Linux-Versionen nicht. Nimm dort einen anderen Computer oder eine Version für diese Macs von [t2linux](https://wiki.t2linux.org/).',
      '**Ersetze den Drucker.** Kaufe einen mit **AirPrint**, denn der braucht keinen Treiber vom Hersteller. Such das genaue Modell vorher in [Apples AirPrint-Liste](https://support.apple.com/102895). Falls du ihn über USB anschließen willst, frag den Hersteller, ob AirPrint auch über USB geht.',
    ],
    lastOld: 'Falls der alte Drucker noch funktioniert, gib ihn jemandem, der Windows oder Linux nutzt. Sonst bring ihn zu einer Sammelstelle für Elektrogeräte. Falls er WLAN-Passwörter, Faxe oder Scans gespeichert hat, setze ihn vorher auf die Werkseinstellungen zurück.',
    end: 'Bitte sag uns, ob er jetzt druckt. Falls nicht, schreibe, welcher Schritt nicht geklappt hat und ob der Drucker an einem anderen Computer oder mit einem älteren macOS funktioniert.',
  },
};

const numbered = steps => steps.map((s, i) => `${i + 1}. ${s}`);

// What's left when the printer can't be used with Tahoe
const lastResort = t => [...numbered(t.lastSteps), '', t.lastOld];

function answer(login, info, lang, windows, { isOlder, escapeText }) {
  const t = TEXT[lang];
  const { brand, model } = info.printer;
  const entry = lookUp(brand, model);
  const kind = verdict(entry, info, isOlder);
  const steps = [t.fix, '', ...numbered([...brand.driver[lang], t.readd, t.test])];
  const firmware = entry && entry.no_firmware
    ? [entry.no_firmware[lang]]
    : [kind === 'firmware-old' ? t.firmwareFirst : t.firmware, '', ...numbered(brand.firmware[lang]), '', `⚠️ ${t.power}`,
      ...(brand.windows ? ['', t.windows, '', t.windowsWhere, '', ...numbered(windows.start[lang]), '', t.noWindows] : [])];
  return [
    `${t.hi(login)} ${t.verdict[kind](printerName(info.printer, escapeText), entry, info)}`,
    ...(entry && entry.note ? ['', entry.note[lang]] : []),
    ...(!entry && brand.unlisted ? ['', brand.unlisted[lang]] : []),
    '',
    ...(kind === 'firmware-old' ? [...firmware, '', ...steps] : [...steps, '', ...firmware]),
    '',
    ...(kind === 'unsupported' ? [t.last, '', t.lastIntro, '', ...lastResort(t), ''] : []),
    t.end,
  ];
}

// ---- Rule -------------------------------------------------------------------

module.exports = {
  name: 'Printer problems',
  events: [
    'issues.opened', 'issues.edited', 'issues.reopened', 'issue_comment.created', 'issue_comment.edited',
    'discussion.created', 'discussion.edited', 'discussion_comment.created',
  ],
  async run({ thread, facts, lib, core }) {
    if (!facts.printers || !facts.windows) throw new Error('printers.json or windows.json is missing or not valid JSON');
    const messages = await lib.personsMessages(thread, core);
    if (!messages) return;

    const login = thread.actor.login;
    const marker = kind => `${MARKER_PREFIX}${login.toLowerCase()}:${kind} -->`;
    const cleanUp = async () => {
      await thread.remove(marker('ask'));
      const open = (await thread.comments()).some(c => c.user && c.user.type === 'Bot' && /<!-- printer-bot:\S+:ask -->/.test(c.body || ''));
      if (!open) await thread.removeLabel(LABEL);
    };

    const text = thread.comment ? (thread.comment.body || '') : messages[0];
    if (!messages.some(m => reportsPrinter(m, lib.ownWords)) || (thread.comment && SOLVED_RE.test(lib.ownWords(text)))) {
      await cleanUp();
      core.info('No printing problem reported, or it is solved');
      return;
    }
    const asked = !!(await thread.findMarker(marker('ask'), { botOnly: true }));
    const info = details(messages, facts.printers.brands, { ownWords: lib.ownWords, asked });
    const lang = lib.language(lib.ownWords(messages.join('\n')));
    const { windows } = facts;
    // Once the answer is there: how to install Windows for the update, if they don't have it
    const helpWithWindows = async () => {
      const entry = info.printer && info.printer.model && lookUp(info.printer.brand, info.printer.model);
      if ((entry && entry.no_firmware) || !messages.some(m => NO_WINDOWS_RE.test(lib.ownWords(m)))) return;
      const options = { version: 'printer', cpu: windowsGuide.cpu(windows, messages.join('\n')), apple: windowsGuide.appleWindows(windows, messages.join('\n')), lang };
      const windowsMarker = windowsGuide.marker(login, options);
      const lines = [windowsMarker, TEXT[lang].install(login), '', ...windowsGuide.guide(windows, options)];
      if (await thread.postOnce(windowsMarker, lines.join('\n'), { botOnly: true })) {
        core.info('Explained how to install Windows');
      }
    };
    if (await thread.findMarker(marker('answer'), { botOnly: true })) {
      core.info('Already answered');
      await helpWithWindows();
      // The answer already has it for printers that are known not to be supported
      const entry = info.printer && info.printer.model && lookUp(info.printer.brand, info.printer.model);
      const has = entry && verdict(entry, info, lib.isOlder) === 'unsupported' && await thread.findMarker(TEXT[lang].last, { botOnly: true });
      if (thread.comment && !has && NO_LUCK_RE.test(lib.ownWords(text))) {
        const lines = [marker('last'), TEXT[lang].lastFollowUp(login), '', ...lastResort(TEXT[lang])];
        if (await thread.postOnce(marker('last'), lines.join('\n'), { botOnly: true })) core.info('Explained what else they can do');
      }
      return;
    }
    const wanted = missing(info);
    // Nobody is held up by a version they can't find: once they've replied, brand and model are
    // enough. Before that, the firmware version is, or the driver version if there's no firmware.
    const complete = !wanted.includes('model') && ((asked && thread.comment)
      || (!wanted.includes('firmware') && (info.firmware || info.noFirmware || !wanted.includes('driver'))));
    if (complete) {
      await thread.postOnce(marker('answer'), [marker('answer'), ...answer(login, info, lang, windows, lib)].join('\n'), { botOnly: true });
      await helpWithWindows();
      await cleanUp();
      core.info('Answered the printer problem');
      return;
    }
    const request = [marker('ask'), ...ask(login, info, wanted, lang, lib)].join('\n');
    // In issues an earlier request is updated when something else is missing now
    if (thread.isDiscussion) await thread.postOnce(marker('ask'), request, { botOnly: true });
    else await thread.upsert(marker('ask'), request);
    core.info(`Asked for the printer details: ${wanted.join(', ')}`);
    if (!thread.labelNames().some(l => l.toLowerCase() === LABEL)) {
      await thread.addLabels([LABEL], { color: 'FBCA04', description: 'Printer problem reported without the printer\'s model and firmware version' });
    }
  },
  // For tests
  reportsPrinter, details, lookUp, verdict, missing, ask, answer, NO_WINDOWS_RE, NO_LUCK_RE,
};
