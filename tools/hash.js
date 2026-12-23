async function hashPassword(password) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), {name:'PBKDF2'}, false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({name:'PBKDF2', salt, iterations:100000, hash:'SHA-256'}, key, 256);
  const toB64 = (arr) => Buffer.from(arr).toString('base64');
  return `${toB64(salt)}:${toB64(new Uint8Array(bits))}`;
}
const password = process.argv[2];
if (!password) { console.log('Cara pakai: node tools/hash.js "password-lu"'); process.exit(1); }
hashPassword(password).then(hash => {
  console.log('\n=== HASIL HASH ===');
  console.log(hash);
  console.log('\n=== COMMAND UPDATE USER ===');
  console.log(`npx wrangler d1 execute WISUDA_DB --remote --command="UPDATE users SET password_hash='${hash}' WHERE username='NAMA_USER_LU';"`);
});
