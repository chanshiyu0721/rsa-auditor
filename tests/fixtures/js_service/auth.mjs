import { generateKeyPairSync, createSign, constants } from "node:crypto";
import jwt from "jsonwebtoken";

export function signingEvidence(payload, serialized) {
    const { privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
    const signer = createSign("RSA-SHA256");
    signer.update(serialized);
    const signature = signer.sign({ key: privateKey, padding: constants.RSA_PKCS1_PADDING });
    return { signature, token: jwt.sign(payload, privateKey, { algorithm: "RS256" }) };
}
