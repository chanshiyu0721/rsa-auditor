import * as node from "node:crypto";

node.generateKeyPairSync("rsa", { modulusLength: 2048 });
node.createECDH("secp384r1");
node.generateKeyPairSync("x25519");
node.createSign("RSA-SHA384");
