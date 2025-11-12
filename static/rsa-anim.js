// static/rsa-anim.js
// Simple, robust animation runner that dispatches 'rsaAnimComplete' at the end.
(() => {
  const sleep = ms => new Promise(r => setTimeout(r, ms));
  const E = id => document.getElementById(id);
  const animArea = E('anim-area');

  // safe logger
  function loggerInit(el) {
    if (!el) return (m) => console.log('[rsa-anim]', m);
    el.innerText = '';
    return (m) => {
      const ts = new Date().toLocaleTimeString();
      el.innerText += `[${ts}] ${m}\n`;
      el.scrollTop = el.scrollHeight;
      console.log('[rsa-anim]', m);
    };
  }

  // byte hex helper
  function bytesToHex(arr) {
    if (!arr) return '';
    return arr.map(b => b.toString(16).padStart(2, '0')).join(' ');
  }

  async function animateKeygen(steps, log) {
    if (!steps) return;
    log('🔑 Key generation animation starting...');
    await sleep(500); log(`1) p = ${steps.p || '(missing)'}`);
    await sleep(600); log(`2) q = ${steps.q || '(missing)'}`);
    await sleep(600); log(`3) n = ${steps.n || '(missing)'}`);
    await sleep(600);
    if (steps.phi) log(`4) φ(n) = ${steps.phi}`);
    else log('4) φ(n) not provided (skipping compute)');
    await sleep(600); log(`5) e = ${steps.e || '(missing)'}`);
    await sleep(600); log(`6) d = ${steps.d || '(missing)'}`);
    await sleep(300); log('✅ Key generation animation finished.');
  }

  async function animateEncrypt(enc, log) {
    if (!enc) return;
    log('🔐 Encryption animation starting...');
    await sleep(400); log(`Plaintext: "${enc.plaintext || ''}"`);
    await sleep(400); log(`Bytes: [${(enc.bytes || []).join(', ')}]`);
    await sleep(350); log(`Hex: ${bytesToHex(enc.bytes || [])}`);
    await sleep(500); log(`Integer m = ${enc.m_int || '(missing)'}`);
    await sleep(700); log('Compute c = m^e mod n (server-side) ...');
    await sleep(700); log(`Cipher integer c = ${enc.c_int || '(missing)'}`);
    await sleep(400); log(`Ciphertext (Base64) = ${enc.c_b64 || '(missing)'}`);
    await sleep(200); log('✅ Encryption animation finished.');
  }

  async function animateDecrypt(dec, log) {
    if (!dec) return;
    log('🔓 Decryption animation starting...');
    await sleep(400); log(`Ciphertext (Base64): ${dec.cipher_b64 || ''}`);
    await sleep(400); log(`Cipher bytes: [${(dec.c_bytes || []).join(', ')}]`);
    await sleep(400); log(`Cipher integer c = ${dec.c_int || '(missing)'}`);
    await sleep(700); log('Compute m = c^d mod n (server-side) ...');
    await sleep(700); log(`Recovered integer m = ${dec.m_int || '(missing)'}`);
    await sleep(300); log(`Recovered plaintext: "${dec.plaintext || ''}"`);
    await sleep(200); log('✅ Decryption animation finished.');
  }

  async function run() {
    const log = loggerInit(animArea);

    // tiny delay to allow render + Jinja injection
    await sleep(40);

    const VIS = (typeof window !== 'undefined') ? window.VIS : null;
    if (!VIS) {
      log('No animation data found (window.VIS missing). Dispatching completion to show final result.');
      // still dispatch to reveal result (so UI doesn't hang)
      document.dispatchEvent(new Event('rsaAnimComplete'));
      return;
    }

    // compute phi if possible and missing
    if (VIS.key_steps && !VIS.key_steps.phi && VIS.key_steps.p && VIS.key_steps.q) {
      try {
        const p = BigInt(VIS.key_steps.p);
        const q = BigInt(VIS.key_steps.q);
        VIS.key_steps.phi = ((p - 1n) * (q - 1n)).toString();
      } catch (e) {
        // ignore
      }
    }

    try {
      if (VIS.key_steps) await animateKeygen(VIS.key_steps, log);
      if (VIS.enc_steps) await animateEncrypt(VIS.enc_steps, log);
      if (VIS.dec_steps) await animateDecrypt(VIS.dec_steps, log);
    } catch (err) {
      log('Animation error: ' + (err && err.message ? err.message : String(err)));
    }

    // signal completion so template can reveal results and scroll
    document.dispatchEvent(new Event('rsaAnimComplete'));
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', run);
  } else {
    setTimeout(run, 0);
  }
})();
