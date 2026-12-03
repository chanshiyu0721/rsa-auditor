export function signDelivery(wallet: { markSigned: (value: string) => void }) {
    return wallet.markSigned("secp256k1");
}
