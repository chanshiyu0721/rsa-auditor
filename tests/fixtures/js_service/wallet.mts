import { Wallet } from "ethers";
import { privateKeyToAccount } from "viem/accounts";
import { sign as signNoble } from "@noble/secp256k1";

export async function signWalletMessage(
    message: Uint8Array,
    key: Uint8Array,
    ethereumPrivateKey: string,
) {
    const wallet = new Wallet(ethereumPrivateKey);
    const account = privateKeyToAccount(ethereumPrivateKey);
    const rawSignature = signNoble(message, key);
    return [
        rawSignature,
        await wallet.signMessage(message),
        await account.signMessage({ message: { raw: message } }),
    ];
}
