// Forge CAT asset index for the dashboard holdings view.
//
// Every asset id tradable on the Forge (api.forge.awizard.dev markets)
// is indexed here so CAT balances resolve without an indexer: for each
// asset, the CAT outer puzzle hash over the wallet's inner puzzle hash
// is where that CAT lands, and coin reads at those hashes are the
// balances. The index is refreshed at runtime from the Forge API
// (resolveForgeAssets) — new listings appear without a deploy; this
// baked list is the fallback when the API is unreachable.
import { createHash } from "crypto";

export interface ForgeAsset {
  assetId: string;
  symbol: string;
  decimals: number;
}

export const FORGE_ASSET_INDEX: ForgeAsset[] = [
  { assetId: "001f4b4f03e1b5bdae1e4a757e9b3d7e5a62032332fb89887c5262bd736f0d68", symbol: "001f4b\u2026", decimals: 3 },
  { assetId: "011a4505e61ef36939a83e9ece2dd6c799607f5d6857423156cd7eac44d49765", symbol: "\u2692\ufe0f\u2692\ufe0f\ud83e\uddd9\u200d\u2642\ufe0f LP", decimals: 3 },
  { assetId: "048b1358f3b55a70c4db22114c2f52569c0398ba19e8212b8daf1cb25c90a641", symbol: "048b13\u2026", decimals: 3 },
  { assetId: "04c83ca76d62fd720b22c1c71830c9d02fc4c6be6083737a05def9f52ee81028", symbol: "\u2692\ufe0f\ud83c\udf31 \u2764\ufe0f LP", decimals: 3 },
  { assetId: "14142d7922b2487d1a145db198f7cc232a99a2798ec7da90279af45270e53465", symbol: "14142d\u2026", decimals: 3 },
  { assetId: "1653a1df583f3ae6a822ab214b74d2a08fb4309025d54f2db140e5e6bc06e9da", symbol: "1653a1\u2026", decimals: 3 },
  { assetId: "1ad673d21799c9a224014ca71f9fe07cbc836fa23fa97b3be275d46d0b8bd9da", symbol: "1ad673\u2026", decimals: 3 },
  { assetId: "1e4e33b858823a681f0377efe9afa77160f82b06e7dd4ba094c0d360dc430795", symbol: "1e4e33\u2026", decimals: 3 },
  { assetId: "213157e5564c7a0d1ef6e751e34076f249ae948552a5828555c150a9eb23b2ab", symbol: "\u2692\ufe0f\u2728\u2764\ufe0f\u200d\ud83d\udd25\ud83e\uddd9\u200d\u2642\ufe0f XCH LP", decimals: 3 },
  { assetId: "216475ebcf59f28e0fb2f99f9a742a59f42e7906ccaff353e535aa83af3c83bb", symbol: "216475\u2026", decimals: 3 },
  { assetId: "2444e71c79fcb69339cc4768445b9a14e85805bfcc09b0b05b7824e4706bc908", symbol: "2444e7\u2026", decimals: 3 },
  { assetId: "339e9512bb050ecc2e0548cbe720692981a9132902b667588c68b8b5f00f0107", symbol: "339e95\u2026", decimals: 3 },
  { assetId: "383fc8ce5ca6d5ee68e74007da856fab938f76cd866c9f879b9381be461a6d31", symbol: "383fc8\u2026", decimals: 3 },
  { assetId: "38a5071bab76410b155d073c9780fe38555d24ddec1a2b64e8f3392864e11978", symbol: "38a507\u2026", decimals: 3 },
  { assetId: "3b19b64418682ad60c6278d85f8076a108c9fb4ca385d401c6d41ba2bfa9612e", symbol: "3b19b6\u2026", decimals: 3 },
  { assetId: "42c6e84ae069d15113f90fe9617e539a891adbfdbc0639495afe6686036dd34a", symbol: "42c6e8\u2026", decimals: 3 },
  { assetId: "49f84392fa4dd3b5b9ab4dda821550c3a06ad0681ec074636a44cf9821a63e71", symbol: "49f843\u2026", decimals: 3 },
  { assetId: "4d38ad9998bd93d3a424a788884f2386fbe076b9edcd36580ae02844388d23af", symbol: "4d38ad\u2026", decimals: 3 },
  { assetId: "6188396ebb38365be3f7aad1d5c0310d1b6ce66180d8847e5da096e2ce33ba1a", symbol: "618839\u2026", decimals: 3 },
  { assetId: "652829318a1cecc6c640ccb0aba8947833a80ca2274708f90ab44b14b8d74e32", symbol: "652829\u2026", decimals: 3 },
  { assetId: "6ae636f1eb6f00b72ff015f64bb86af4f46343697ce576173359b329c89f01a8", symbol: "6ae636\u2026", decimals: 3 },
  { assetId: "6c0af0c08407cb16da6f7021b6e6c1ab49dddc641645a2c28d178e896ec5379e", symbol: "6c0af0\u2026", decimals: 3 },
  { assetId: "70010d83542594dd44314efbae75d82b3d9ae7d946921ed981a6cd08f0549e50", symbol: "70010d\u2026", decimals: 3 },
  { assetId: "7efaf99ff679580895658ab0cbff92e5d68b24ba162432de3ed61414077f4a5c", symbol: "\u2692\ufe0f\u2728\u2764\ufe0f\u200d\ud83d\udd25\ud83e\uddd9\u200d\u2642\ufe0f XCH LP", decimals: 3 },
  { assetId: "7f147901d20472fab470543c5eae51309ee54d4aecfa186f7366e2676141e139", symbol: "7f1479\u2026", decimals: 3 },
  { assetId: "809060ebd276f49d133b2fa32d1c5d90797a3561adece5fa4f0d84fc6790692b", symbol: "\u2692\ufe0f\u2692\ufe0f\ud83e\uddd9\u200d\u2642\ufe0f LP", decimals: 3 },
  { assetId: "84e4b6e52378b3325d5173cc9c142d51fb8159a5bd25c00a21564a2cc889d8df", symbol: "84e4b6\u2026", decimals: 3 },
  { assetId: "8df67763ad273f4a08f8f19f8a172d80b38ad940f32fe20b0b2ed3d665edf575", symbol: "8df677\u2026", decimals: 3 },
  { assetId: "95430751e3894b48820b7da497f04abd0e46fe6d982fa98daf174ff1e35159bd", symbol: "954307\u2026", decimals: 3 },
  { assetId: "a09af8b0d12b27772c64f89cf0d1db95186dca5b1871babc5108ff44f36305e6", symbol: "a09af8\u2026", decimals: 3 },
  { assetId: "a66ce97b58a748b3bb2a8224713620cca0ca00cb87e75837b1f04e3a543aaa40", symbol: "a66ce9\u2026", decimals: 3 },
  { assetId: "ab558b1b841365a24d1ff2264c55982e55664a8b6e45bc107446b7e667bb463b", symbol: "ab558b\u2026", decimals: 3 },
  { assetId: "ae1536f56760e471ad85ead45f00d680ff9cca73b8cc3407be778f1c0c606eac", symbol: "ae1536\u2026", decimals: 3 },
  { assetId: "b0495abe70851d43d8444f785daa4fb2aaa8dae6312d596ee318d2b5834cc987", symbol: "b0495a\u2026", decimals: 3 },
  { assetId: "cb0ede34fda366f9733f602c82ecf5c5e00f0710bf5a03e40afe54239eca6ccd", symbol: "cb0ede\u2026", decimals: 3 },
  { assetId: "cb21f3625d7b4e8f843dda59b4b7866862f16c376077134cc8735e2b3a29c011", symbol: "cb21f3\u2026", decimals: 3 },
  { assetId: "ccda69ff6c44d687994efdbee30689be51d2347f739287ab4bb7b52344f8bf1d", symbol: "ccda69\u2026", decimals: 3 },
  { assetId: "d4f1f6d29e6392c477b84dc65a4379eaba570d29f7930895d89148ab5ed4b343", symbol: "d4f1f6\u2026", decimals: 3 },
  { assetId: "d92268a1df8aa91aa410fcfaaa57583562bdfe9bacb458453f3518c4a3256124", symbol: "d92268\u2026", decimals: 3 },
  { assetId: "dbc10b12861b0ba902bb14a8feeb75df6bf014a0ef14716d6242b9ada3a34de3", symbol: "dbc10b\u2026", decimals: 3 },
  { assetId: "dc19e663e4659cb9b3ef124801eba87bb2fc213a6d4dea949b3dfcc327aef764", symbol: "\u2692\ufe0f\ud83c\udf31 \u2764\ufe0f LP", decimals: 3 },
  { assetId: "dd37f678dda586fad9b1daeae1f7c5c137ffa6d947e1ed5c7b4f3c430da80638", symbol: "dd37f6\u2026", decimals: 3 },
  { assetId: "e1903ca8eee44fad3a23da8140c826512552928565598941ee5be08fdcfca842", symbol: "e1903c\u2026", decimals: 3 },
  { assetId: "e233f9c0ebc092f083aaacf6295402ed0a0bb1f9acb1b56500d8a4f5a5e4c957", symbol: "e233f9\u2026", decimals: 3 },
  { assetId: "e335003c6d59aaaabe27eeeaf8a7b1308765f6bc9492a0b16394f50dec6bdcb7", symbol: "e33500\u2026", decimals: 3 },
  { assetId: "e816ee18ce2337c4128449bc539fbbe2ecfdd2098c4e7cab4667e223c3bdc23d", symbol: "e816ee\u2026", decimals: 3 },
  { assetId: "eb2155a177b6060535dd8e72e98ddb0c77aea21fab53737de1c1ced3cb38e4c4", symbol: "eb2155\u2026", decimals: 3 },
  { assetId: "f0008714bc073131f655f4f6c0fe878f460d4992cb3ec43edaa010926e7952ea", symbol: "f00087\u2026", decimals: 3 },
  { assetId: "f322a205c034fe28681829fa5a2e483ac421f0952eb1292945c8db06e0a471a6", symbol: "f322a2\u2026", decimals: 3 },
  { assetId: "fa4a180ac326e67ea289b869e3448256f6af05721f7cf934cb9901baa6b7a99d", symbol: "fa4a18\u2026", decimals: 3 },
  { assetId: "fbd6e8a90496812371733c04c637268dc14653ac1375d9e9736989da7619bef3", symbol: "fbd6e8\u2026", decimals: 3 },
  { assetId: "fe789863dd6ee42cd54f31a7ecb42dbb37554ccac0a9d03de5d67a534ddbe7af", symbol: "fe7898\u2026", decimals: 3 }];

const FORGE_MARKETS_URL =
  process.env.NEXT_PUBLIC_FORGE_API_URL ??
  "https://api.forge.awizard.dev/api/v1/agent/markets";

/** Live index: Forge API markets merged over the baked index. */
export async function resolveForgeAssets(): Promise<ForgeAsset[]> {
  const byId = new Map(FORGE_ASSET_INDEX.map((a) => [a.assetId, a]));
  try {
    const res = await fetch(FORGE_MARKETS_URL, {
      headers: { Accept: "application/json" },
      next: { revalidate: 300 },
    } as RequestInit);
    if (res.ok) {
      const data = (await res.json()) as {
        network?: unknown;
        markets?: { assets?: unknown }[];
      };
      if (data.network === "mainnet" && Array.isArray(data.markets)) {
        for (const market of data.markets) {
          if (!Array.isArray(market.assets)) continue;
          for (const a of market.assets as Record<string, unknown>[]) {
            const id = a.asset_id;
            if (typeof id !== "string" || !/^[0-9a-f]{64}$/.test(id)) continue;
            if (/^0+$/.test(id)) continue; // native XCH
            byId.set(id, {
              assetId: id,
              symbol: typeof a.symbol === "string" ? a.symbol : `${id.slice(0, 6)}…`,
              decimals: typeof a.decimals === "number" ? a.decimals : 3,
            });
          }
        }
      }
    }
  } catch {
    // baked index stands
  }
  return Array.from(byId.values());
}

/* CAT outer puzzle hash (chia CAT v2), tree-hash form — port of
   spellbook.chia_offer.cat_puzzle_hash. */
const CAT_MOD_HASH =
  "37bef360ee858133b69d595a906dc45d01af50379dad515eb9518abb7c1d2a7a";

function sha256(...parts: Buffer[]): Buffer {
  const h = createHash("sha256");
  for (const p of parts) h.update(p);
  return h.digest();
}
const atomHash = (atom: Buffer) => sha256(Buffer.from([1]), atom);
const pairHash = (l: Buffer, r: Buffer) => sha256(Buffer.from([2]), l, r);
const listHash = (items: Buffer[]): Buffer =>
  items.length === 0
    ? atomHash(Buffer.alloc(0))
    : pairHash(items[0], listHash(items.slice(1)));
const quoteHash = (argHash: Buffer) =>
  pairHash(atomHash(Buffer.from([1])), argHash);

function curryEnvHash(argHashes: Buffer[]): Buffer {
  if (argHashes.length === 1)
    return listHash([
      atomHash(Buffer.from([4])),
      quoteHash(argHashes[0]),
      atomHash(Buffer.from([1])),
    ]);
  return listHash([
    atomHash(Buffer.from([4])),
    quoteHash(argHashes[0]),
    curryEnvHash(argHashes.slice(1)),
  ]);
}

/** Where `assetId` CAT paid to `innerPuzzleHash` (64 hex) lands. */
export function catPuzzleHash(assetId: string, innerPuzzleHash: string): string {
  const modHash = Buffer.from(CAT_MOD_HASH, "hex");
  const env = curryEnvHash([
    atomHash(modHash),
    atomHash(Buffer.from(assetId, "hex")),
    Buffer.from(innerPuzzleHash, "hex"),
  ]);
  // (a (q . mod) env)
  return listHash([
    atomHash(Buffer.from([2])),
    quoteHash(modHash),
    env,
  ]).toString("hex");
}
