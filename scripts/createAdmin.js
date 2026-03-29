const bcrypt = require("bcryptjs");

const password = "kiki2009"; // podés cambiarla

async function run() {
  const hash = await bcrypt.hash(password, 10);

  console.log("PASSWORD:", password);
  console.log("HASH:", hash);
}

run();