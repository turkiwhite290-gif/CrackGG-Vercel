
const bcrypt = require('bcryptjs');
const readline = require('readline');

const rl = readline.createInterface({
  input: process.stdin,
  output: process.stdout
});

rl.question('Wpisz nowe haslo administratora: ', async (password) => {
  const hash = await bcrypt.hash(password, 12);

  console.log('\nHASH DO VERCEL:\n');
  console.log(hash);

  console.log('\nTest hasla:', await bcrypt.compare(password, hash) ? 'OK' : 'BLAD');

  rl.close();
});
