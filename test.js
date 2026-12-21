// Automated checks for the Free Security Toolkit.
// Usage: node test.js index.html
// Loads the page's own script in a stubbed DOM and checks link, message and password analysis.
const fs = require('fs'), vm = require('vm');

const file = process.argv[2] || 'index.html';
const html = fs.readFileSync(file, 'utf8');
let code = html.match(/<script>([\s\S]*?)<\/script>/)[1];
code = code.replace('(function(){', 'var __api={};(function(){');
code = code.replace(/\n\}\)\(\);\s*$/, '\n__api.analyze=analyze;__api.analyzeUrl=analyzeUrl;__api.analyzeMsg=analyzeMsg;\n})();');

function mk() {
  return {
    value: '', checked: true, children: [{}, {}, {}, {}, {}], style: { setProperty() {} }, textContent: '',
    className: '', hidden: false, type: '', tabIndex: 0,
    addEventListener() {}, appendChild() {}, setAttribute() {}, focus() {}
  };
}
const els = {};
els.glen = mk(); els.glen.value = '16';
const document = {
  documentElement: {},
  getElementById: id => els[id] || (els[id] = mk()),
  createElement: () => mk(),
  createRange() { return { selectNodeContents() {} }; }
};
const ctx = {
  document, navigator: {}, console, URL, Math, Array, Set, Uint32Array, Number,
  window: { addEventListener() {}, getSelection() { return { removeAllRanges() {}, addRange() {} }; } },
  crypto: require('crypto').webcrypto
};
vm.createContext(ctx);
vm.runInContext(code, ctx);
const api = ctx.__api;

let wrong = 0;

// [expected, url]  SAFE means score < 20, FAKE means score >= 20
const urls = [
  ['SAFE', 'https://www.google.com/'],
  ['SAFE', 'https://github.com/anthropics'],
  ['SAFE', 'https://www.bkash.com/en'],
  ['SAFE', 'https://shop.bkash.com/pay'],
  ['SAFE', 'https://www.dutchbanglabank.com/'],
  ['SAFE', 'https://nagad.com.bd'],
  ['SAFE', 'https://www.islamibankbd.com/'],
  ['SAFE', 'https://www.bracbank.com/en'],
  ['SAFE', 'https://bangladesh.gov.bd'],
  ['SAFE', 'https://www.passport.gov.bd/'],
  ['SAFE', 'https://www.nbr.gov.bd/'],
  ['SAFE', 'https://accounts.google.com/signin'],
  ['SAFE', 'https://mail.google.com/mail/u/0/'],
  ['SAFE', 'https://login.microsoftonline.com/common/oauth2'],
  ['SAFE', 'https://www.amazon.com/dp/B000'],
  ['SAFE', 'https://en.wikipedia.org/wiki/.bd'],
  ['SAFE', 'https://www.applebees.com/'],
  ['SAFE', 'https://www.pineapple.com/'],
  ['SAFE', 'https://amazing.com/'],
  ['SAFE', 'https://example.com'],
  ['SAFE', 'https://www.prothomalo.com/'],
  ['SAFE', 'https://www.thedailystar.net/business'],
  ['SAFE', 'https://myfiles.netlify.app/'],
  ['SAFE', 'https://someone.github.io/'],
  ['FAKE', 'http://paypa1-secure-login.xyz/verify'],
  ['FAKE', 'http://192.168.0.7/bkash/login'],
  ['FAKE', 'https://accounts.google.com.verify-user.top/signin'],
  ['FAKE', 'https://bkash-bonus.top'],
  ['FAKE', 'https://faceb00k.com/login'],
  ['FAKE', 'https://bit.ly/3abc'],
  ['FAKE', 'https://nagad.com.bd.secure-login.xyz'],
  ['FAKE', 'http://bkash.com@evil.com/'],
  ['FAKE', 'https://xn--pypal-4ve.com'],
  ['FAKE', 'https://gov-bd-nid-verify.com/login'],
  ['FAKE', 'https://rnicrosoft.com/login'],
  ['FAKE', 'https://dutchbanglabank.com.fake.top/'],
  ['FAKE', 'https://bkash.com.bd-login.com/'],
  ['FAKE', 'https://islamibank-bd.com/login'],
  ['FAKE', 'https://www.bkashh.com/offer'],
  ['FAKE', 'https://www.bkashbd.com/'],
  ['FAKE', 'https://bkash.com.bd/'],
  ['FAKE', 'https://bkash-login.netlify.app/'],
  ['FAKE', 'https://example.com/bkash-official.apk'],
  ['FAKE', 'javascript:alert(1)']
];
console.log('--- Links ---');
for (const [exp, u] of urls) {
  const r = api.analyzeUrl(u);
  const bad = (exp === 'SAFE' && r.score >= 20) || (exp === 'FAKE' && r.score < 20);
  if (bad) wrong++;
  console.log(String(r.score).padStart(3), exp, bad ? 'WRONG' : 'ok   ', u);
}

const msgs = [
  ['SCAM', 'প্রিয় গ্রাহক, আপনার বিকাশ অ্যাকাউন্ট ২৪ ঘণ্টার মধ্যে বন্ধ হয়ে যাবে। এখনই পিন ও ওটিপি দিয়ে ভেরিফাই করুন: http://bkash-verify.top/login'],
  ['SCAM', 'Congratulations! You have won a 50,000 Tk lottery. Send 500 Tk processing fee to claim: bit.ly/xyz123'],
  ['SCAM', "Part time job! Work from home and earn 5000 Tk daily. Call or WhatsApp +8801712345678 now, don't tell anyone"],
  ['SAFE', 'Your OTP is 482913. Do not share this code with anyone.'],
  ['SAFE', 'আপনার ওটিপি 123456। কাউকে বলবেন না।'],
  ['SAFE', 'আজ বিকেলে মিটিং ৪টায়। রুম নম্বর ২১০।'],
  ['SAFE', 'Hi, dinner at 8? I booked the table at https://www.google.com/maps'],
  ['SAFE', 'আপনার বিকাশ অ্যাপে ৫০০ টাকা পেয়েছেন। TrxID ABC123. বিস্তারিত: bkash.com']
];
console.log('--- Messages ---');
for (const [exp, m] of msgs) {
  const r = api.analyzeMsg(m);
  const bad = (exp === 'SAFE' && r.score >= 20) || (exp === 'SCAM' && r.score < 20);
  if (bad) wrong++;
  console.log(String(r.score).padStart(3), exp, bad ? 'WRONG' : 'ok   ', m.slice(0, 60));
}

// [password, 'max' or 'min', level]  levels run 0 (very weak) to 4 (very strong)
const pws = [
  ['password', 'max', 1], ['P@ssw0rd', 'max', 1], ['qwerty123', 'max', 1], ['1234', 'max', 0],
  ['aaaaaaaaaaaa', 'max', 1], ['bangladesh123', 'max', 1], ['Dhaka@2024', 'max', 1],
  ['correct horse battery staple', 'max', 1],
  ['j7$Kp!2mZq9#Lw', 'min', 3], ['xK9#mQ2$vL7@nP4!', 'min', 3]
];
console.log('--- Passwords ---');
for (const [p, kind, lvl] of pws) {
  const a = api.analyze(p);
  const bad = kind === 'max' ? a.level > lvl : a.level < lvl;
  if (bad) wrong++;
  console.log(a.level, String(a.bits).padStart(4), bad ? 'WRONG' : 'ok   ', p);
}

console.log(wrong ? `\n${wrong} check(s) failed` : '\nAll checks passed');
process.exit(wrong ? 1 : 0);
