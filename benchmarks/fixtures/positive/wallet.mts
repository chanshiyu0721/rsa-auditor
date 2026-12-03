import { ethers } from "ethers";
import * as jwt from "jsonwebtoken";

export function walletMessage(material: string, message: string) {
    const wallet = new ethers.Wallet(material);
    return wallet.signMessage(message);
}

export function publicJWT(claims: Record<string, unknown>) {
    return jwt.sign(claims, key, { algorithm: "RS256" });
}
