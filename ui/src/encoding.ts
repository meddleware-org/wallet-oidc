// The two small text functions the page needs: the bytes of the message the wallet signs, and the shortened address shown to the person.
//
// They live apart from the flow so each can be tested on its own, and because the first one decides what the signature covers.

/**
 * The bytes the wallet signs: the message exactly as the provider sent it, in UTF-8, with no trimming, no normalisation and no
 * line-ending change. The provider rebuilds the text from its own record and checks the signature against those bytes, so any
 * difference would make a good signature fail.
 * @param message - the text from `POST /challenge`
 * @returns its UTF-8 bytes
 */
export function messageBytes(message: string): Uint8Array {
  return new TextEncoder().encode(message)
}

/**
 * An address shortened for display: the first six and the last four characters. The page never shows or logs a full address.
 * @param address - the wallet's address
 * @returns the shortened form, or the address itself when it is too short to shorten (so nothing is lost from a short value)
 */
export function shortAddress(address: string): string {
  if (address.length <= 12) return address
  return `${address.slice(0, 6)}…${address.slice(-4)}`
}
