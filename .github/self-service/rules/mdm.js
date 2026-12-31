// Answers questions about MDM. There's no help with bypassing it. Anyone who asks how to
// remove it is first asked whether they have the organization's permission or manage its
// devices. Only then do they get Apple's official steps, which need admin access anyway.
// Everyone else is told that we can't help. The same goes for breaking into an admin account.
//
// Each person gets each answer at most once per thread. The hidden marker of the question
// keeps the person's language, because a reply like "да" is too short to recognize it.

const MDM = String.raw`(?:\bmdm\b|\bmobile\s+device\s+management\b|\bremote\s+management\b|\bdevice\s+enrol?lment\b|\bjamf\b|\bintune\b|\bgeräteverwaltung\b|\bfernverwaltung\b)`;
const BYPASS = String.raw`(?:\bby-?pass\w*|\bcircumvent\w*|\b(?:get|getting|go|work)\s+(?:around|past)\b|\b(?:skip|skipping|evade|avoid|defeat|crack|hack)\b|\bum(?:gehen|gehe|geht|gangen|zugehen|gehung)\b|\baushebeln\b|überspringen\b)`;
const REMOVE = String.raw`(?:\b(?:remove|removing|removal|delete|deleting|disable|disabling|unlock|unlocking|unenrol?l|unenrol?ling)\b|\b(?:get|getting)\s+rid\s+of\b|\bturn(?:ing)?\s+off\b|\b(?:disappear|vanish|go\s+away)\b|\b(?:entfernen|entferne|entsperren|deaktivieren|deaktiviere|loswerden|loszuwerden|ausschalten|abschalten)\b|löschen\b)`;
const near = verb => new RegExp(`${MDM}[^\\n]{0,120}${verb}|${verb}[^\\n]{0,120}${MDM}`, 'i');
const MDM_RE = new RegExp(MDM, 'i');
const BYPASS_RE = near(BYPASS);
const REMOVE_RE = near(REMOVE);
const SERIAL_RE = /\bserial\b|\bseriennummer\b/i;
const LOCKED_RE = /\bmdm[\s-]*(?:locked|lock|blocked|gesperrt|sperre)\b/i;

// "How do I brute force the admin account?"
const CRACK = String.raw`(?:\bbrute[\s-]*forc\w*|\b(?:crack|cracking|hack|hacking|(?<!\bI\s)guess|guessing|break\s+into|breaking\s+into|steal|stealing)\b|\b(?:knacken|knacke|hacken|hacke|erraten|errate|stehlen)\b)`;
const ACCOUNT = String.raw`(?:\badmin(?:istrator)?s?\b|\badmin(?:istrator)?[\s-]*(?:account|password|passwort|konto|kennwort|zugang|login)\w*|\b(?:mdm|jamf|intune|apple\s+business(?:\s+manager)?|apple\s+school\s+manager)[\s-]+(?:account|password|passwort|konto|kennwort|login)\w*|\b(?:password|passwort|kennwort)\b)`;
const CRACK_RE = new RegExp(`${CRACK}[^\\n.!?]{0,60}${ACCOUNT}|${ACCOUNT}[^\\n.!?]{0,60}${CRACK}`, 'i');
const ASKS_RE = /\?|\b(?:how\s+(?:do|can|could|should|would|to)|(?:can|could)\s+(?:i|you|we)|help\s+me|is\s+there\s+(?:a|any)\s+(?:way|tool)|wie\s+(?:kann|geht|\w+\s+ich)|kann\s+(?:ich|man)|kannst\s+du|könnt\s+ihr)\b/i;
// A security report, not a request
const ATTACK_RE = /\b(?:attacker\w*|vulnerab\w*|exploit\w*|cve-\d+|angreifer\w*|sicherheitslücke\w*)\b/i;

// Someone else already says that there's no help, or it's about keeping MDM working
const REFUSAL_RE = /(?:\b(?:not|cannot|never)|n['’]t)\s+(?:\w+\s+){0,3}(?:help|assist|support)\b|\b(?:helfen|helfe|hilft|unterstützen|unterstützt)\s+(?:\w+\s+){0,2}(?:nicht|nie)\b/i;
const KEEP_RE = /\bre-?enrol|\b(?:without|ohne)\s+(?:\w+\s+){0,2}(?:remov|delet|disabl|los|zu\s+entf)|\b(?:breaks?|broke|broken|stopped\s+working)\b|\bfunktioniert\s+nicht\s+mehr\b/i;

// "I have their permission", "I'm the MDM admin", "I manage our company's Macs"
const PERMITTED_RE = new RegExp([
  String.raw`\b(?:have|got|received|with)\s+(?:\w+['’]?\w*\s+){0,4}(?:permission|authori[sz]ation|approval|consent|admin(?:istrator)?\s+access)\b`,
  String.raw`\b(?:organi[sz]ation|company|employer|school|admin\w*|boss|it\s+department)\s+(?:has\s+|have\s+)?(?:allowed|approved|agreed|permitted|authori[sz]ed|gave)\b`,
  String.raw`\bI(?:['’]?m|\s+am)\s+(?:\w+['’]?\w*\s+){0,4}(?:admin|administrator)\b(?!\s+(?:on|of|for)\s+(?:this|my|the)\s+(?:mac\w*|computer|account))`,
  String.raw`\b(?:I|we)\s+(?:do\s+)?(?:manage|administer)\b`,
  String.raw`\bich\s+(?:verwalte|administriere)\b|\bich\s+bin\s+(?:\w+\s+){0,3}(?:admin|administrator)\b`,
  String.raw`\b(?:habe|haben|mit)\s+(?:\w+\s+){0,4}(?:erlaubnis|genehmigung|zustimmung|admin-?zugriff)\b`,
].join('|'), 'i');
const NOT_PERMITTED_RE = new RegExp([
  String.raw`(?:\b(?:no|not|never|without|cannot|if|whether)|n['’]t)\s+(?:\w+['’]?\w*\s+){0,5}(?:permission|authori[sz]ation|approval|consent|admin\w*|manage|allowed)\b`,
  String.raw`\b(?:kein\w*|nicht|ohne|ob|wenn|falls)\s+(?:\w+\s+){0,4}(?:erlaubnis|genehmigung|zustimmung|admin[\w-]*)\b|\bverwalte\s+(?:\w+\s+){0,4}nicht\b`,
  String.raw`\b(?:bought|purchased)\b[^.\n]{0,40}\b(?:used|second[\s-]?hand|refurbished|ebay)\b|\bgebraucht\s+gekauft\b`,
].join('|'), 'i');

// The first word of the reply. Short replies aren't translated, so also in other languages
const first = words => new RegExp(`^[^\\p{L}]*(?:@[\\w-]+[^\\p{L}]*)?(?:${words})(?!\\p{L})`, 'iu');
const YES_RE = first('yes|yeah|yep|yup|ja|jawohl|да|так|oui|si|sí|sim|tak|evet|ano|áno|igen|ναι|はい|是');
const NO_RE = first('no|nope|nah|nein|nee|нет|не|ні|non|não|nie|hayır|ne|nem|όχι|いいえ|不是|否');

const APPLE_RELEASE = 'https://support.apple.com/guide/business/axmec4d28461/web';
const APPLE_PROFILE = 'https://support.apple.com/guide/mac-help/mh35561/mac';

const TEXT = {
  en: {
    hi: login => `Hi @${login},`,
    bypass: [
      'we don\'t help with bypassing MDM, and that includes changing the serial number.',
      '',
      'The only legal way is to ask the organization\'s administrator to remove the Mac from MDM, or to remove it yourself if you have admin access to the MDM. If you bought the Mac used, ask the seller to arrange it with the organization.',
    ],
    ask: [
      'before we can answer that: **do you have permission from the organization this Mac belongs to, or do you manage the organization\'s devices yourself?**',
      '',
      'Please reply with "yes" or "no", and which of the two it is.',
    ],
    no: [
      'removing MDM without the organization\'s permission is not allowed and can be illegal, so we can\'t help with it here.',
      '',
      'Please ask the organization\'s administrator to remove the Mac from MDM. If you bought the Mac used, ask the seller to arrange it with the organization.',
    ],
    crack: [
      'breaking into an admin account, for example by brute-forcing or guessing its password, is illegal without the owner\'s authorization, so we can\'t help with it here.',
      '',
      'If you manage the devices and lost access to your own account, ask another administrator of your organization, or use the official account recovery of Apple or the MDM provider. If it isn\'t your account, ask the organization\'s administrator to remove the Mac from MDM.',
    ],
    steps: [
      'here\'s how to remove MDM officially. Steps 2 to 4 need admin access, so if you only have permission, ask the administrator to do them:',
      '',
      '1. Back up the Mac. It has to be erased at the end.',
      '2. Turn off Activation Lock if it\'s on. It can\'t be managed in Apple Business anymore after step 4.',
      '3. Remove (unenroll) the Mac in the MDM.',
      '4. If the Mac is leaving the organization for good, sign in to Apple Business (previously Apple Business Manager) or Apple School Manager, find the Mac in the devices list, select it and choose **Release from Organization**. Otherwise the Mac can enroll again after it\'s erased.',
      '5. On the Mac, open **System Settings → General → Device Management**. If the MDM profile is still there, select it and click the Remove button. If that isn\'t possible, the administrator has to remove it.',
      '6. After releasing the Mac, erase it and install macOS again.',
      '',
      `More details from Apple: [Release devices](${APPLE_RELEASE}) and [Remove a configuration profile](${APPLE_PROFILE})`,
    ],
    end: '_Answered automatically. If you meant something else, just say so._',
  },
  de: {
    hi: login => `Hallo @${login},`,
    bypass: [
      'beim Umgehen von MDM helfen wir nicht, auch nicht über eine Änderung der Seriennummer.',
      '',
      'Der einzige legale Weg ist, den Administrator der Organisation zu bitten, den Mac aus dem MDM zu entfernen, oder das selbst zu tun, wenn du Admin-Zugriff auf das MDM hast. Wurde der Mac gebraucht gekauft, bitte den Verkäufer, das mit der Organisation zu klären.',
    ],
    ask: [
      'bevor wir das beantworten können: **Hast du die Erlaubnis der Organisation, der dieser Mac gehört, oder verwaltest du die Geräte der Organisation selbst?**',
      '',
      'Bitte antworte mit „Ja“ oder „Nein“ und schreib dazu, was von beidem zutrifft.',
    ],
    no: [
      'MDM ohne Erlaubnis der Organisation zu entfernen ist nicht erlaubt und kann illegal sein, deshalb können wir hier nicht dabei helfen.',
      '',
      'Bitte den Administrator der Organisation, den Mac aus dem MDM zu entfernen. Wurde der Mac gebraucht gekauft, bitte den Verkäufer, das mit der Organisation zu klären.',
    ],
    crack: [
      'in ein Admin-Konto einzudringen, zum Beispiel per Brute-Force oder durch Erraten des Passworts, ist ohne Erlaubnis des Inhabers illegal, deshalb können wir hier nicht dabei helfen.',
      '',
      'Wenn du die Geräte verwaltest und den Zugang zu deinem eigenen Konto verloren hast, wende dich an einen anderen Administrator deiner Organisation oder nutze die offizielle Kontowiederherstellung von Apple oder dem MDM-Anbieter. Ist es nicht dein Konto, bitte den Administrator der Organisation, den Mac aus dem MDM zu entfernen.',
    ],
    steps: [
      'so wird MDM offiziell entfernt. Für die Schritte 2 bis 4 ist Admin-Zugriff nötig. Wenn du nur die Erlaubnis hast, bitte den Administrator darum:',
      '',
      '1. Ein Backup des Macs machen. Er muss am Ende gelöscht werden.',
      '2. Die Aktivierungssperre ausschalten, falls sie an ist. Nach Schritt 4 lässt sie sich in Apple Business nicht mehr verwalten.',
      '3. Den Mac im MDM entfernen (abmelden).',
      '4. Verlässt der Mac die Organisation dauerhaft: bei Apple Business (früher Apple Business Manager) oder Apple School Manager anmelden, den Mac in der Geräteliste suchen, auswählen und aus der Organisation freigeben (**Release from Organization**). Sonst kann er sich nach dem Löschen wieder im MDM anmelden.',
      '5. Auf dem Mac **Systemeinstellungen → Allgemein → Geräteverwaltung** öffnen. Ist das MDM-Profil noch da, es auswählen und auf die Taste zum Entfernen klicken. Geht das nicht, muss der Administrator es entfernen.',
      '6. Nach der Freigabe den Mac löschen und macOS neu installieren.',
      '',
      `Mehr dazu von Apple: [Geräte freigeben](${APPLE_RELEASE}) und [Konfigurationsprofil entfernen](${APPLE_PROFILE})`,
    ],
    end: '_Automatisch beantwortet. Falls etwas anderes gemeint war, einfach Bescheid geben._',
  },
};

// Which answer fits: 'crack', 'bypass', 'ask', 'no', 'steps' or null. `got`: the answers this person
// already has here, `reply`: this is a new comment, `next`: their first one after the question
function decide(text, { got = new Set(), reply = false, next = false } = {}) {
  if (REFUSAL_RE.test(text) && !got.has('ask')) return null;
  // Even with permission. Without MDM in the thread only when it's a clear question about an admin account
  if (CRACK_RE.test(text) && !ATTACK_RE.test(text)
    && (got.size || (ASKS_RE.test(text) && (MDM_RE.test(text) || /\badmin/i.test(text))))) return 'crack';
  const denied = NOT_PERMITTED_RE.test(text);
  const permitted = !denied && PERMITTED_RE.test(text);
  const remove = REMOVE_RE.test(text) || LOCKED_RE.test(text);
  // Changing the serial number to get rid of MDM is a bypass too
  const bypass = BYPASS_RE.test(text) || (remove && SERIAL_RE.test(text));
  const topic = !KEEP_RE.test(text) && (bypass || remove);

  if (got.has('ask') && !got.has('steps')) {
    if (denied) return 'no';
    if (permitted) return 'steps';
    if (bypass) return 'bypass';
    if (reply && next && NO_RE.test(text)) return 'no';
    if (reply && next && YES_RE.test(text)) return 'steps';
    // Still about MDM, but no yes
    return reply && MDM_RE.test(text) ? 'no' : null;
  }
  if (!topic) return got.has('bypass') && permitted ? 'steps' : null;
  if (permitted) return 'steps';
  if (bypass) return 'bypass';
  return denied ? 'no' : 'ask';
}

module.exports = {
  name: 'MDM',
  events: [
    'issues.opened', 'issues.edited', 'issue_comment.created', 'issue_comment.edited',
    'discussion.created', 'discussion.edited', 'discussion_comment.created',
  ],
  decide,
  async run({ thread, lib, core, context, event, state }) {
    const { actor, comment } = thread;
    if (!actor || actor.type === 'Bot' || thread.actorIsMaintainer || thread.labelNames().includes('bot-ignore')) return;
    // Contributors commenting on someone else's thread are helping, not asking
    if (comment && !thread.commentByAuthor && thread.actorAssociation === 'CONTRIBUTOR') { core.info('Skipped: contributor helping'); return; }

    const text = lib.ownWords(comment ? comment.body : `${thread.title}\n${thread.body}`);
    const login = actor.login.toLowerCase();
    const got = new Set();
    let next = false;
    let asked = null;
    for (const c of await thread.comments()) {
      const marker = c.user && c.user.type === 'Bot' && (c.body || '').match(/<!-- mdm:(\w+):([\w-]+)(?: language:([\p{L} ()-]+?))? -->/u);
      if (marker && marker[2] === login) {
        got.add(marker[1]);
        if (marker[1] === 'ask') { asked = marker[3] || null; next = true; }
      } else if (c.user && c.user.login.toLowerCase() === login && !(comment && (c.id === comment.id || c.id === comment.node_id))) {
        next = false;
      }
    }

    const answer = decide(text, { got, reply: event.endsWith('comment.created'), next });
    if (!answer) { core.info('Nothing about MDM to answer'); return; }
    // Keeps the other rules from explaining how to change the serial number
    state.answered = true;
    if (got.has(answer)) { core.info(`Already answered (${answer})`); return; }

    // A short reply doesn't show the language, the question before it does
    if (!context.payload.reply_language && asked && lib.wordCounts(text).en < 3) context.payload.reply_language = asked;
    const language = context.payload.reply_language;
    const t = TEXT[language === 'German' || lib.language(text) === 'de' ? 'de' : 'en'];
    const kept = answer === 'ask' && (language || (t === TEXT.de && 'German'));
    const marker = `<!-- mdm:${answer}:${login}${kept ? ` language:${kept}` : ''} -->`;
    await thread.post([marker, `${t.hi(actor.login)} ${t[answer][0]}`, ...t[answer].slice(1), '', t.end].join('\n'));
    core.info(`Answered: ${answer}`);
  },
};
