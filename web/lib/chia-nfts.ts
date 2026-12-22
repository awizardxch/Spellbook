// Chia NFTs held at an address, from MintGarden's public index. An NFT's
// coin sits at a puzzle hash of its own, so the relay cannot look it up by
// address. Read-only: only the address's puzzle hash is sent.

const API: Record<"mainnet" | "testnet", string> = {
  mainnet: "https://api.mintgarden.io",
  testnet: "https://api.testnet.mintgarden.io",
};
const PAGE_SIZE = 100;
const MAX_PAGES = 5;
const PARALLEL = 8;
const TIMEOUT_MS = 8000;

export interface ChiaNft {
  /** the NFT's own id, nft1… */
  contract: string;
  tokenId: string;
  name: string | null;
  collection: string | null;
  image: string | null;
}

function text(v: unknown): string | null {
  if (typeof v !== "string") return null;
  const clean = v.replace(/[\u0000-\u001f\u007f]/g, "").trim();
  return clean ? clean.slice(0, 120) : null;
}

/** Only MintGarden's own thumbnails: an NFT's own image link can point at
 *  any server, which would then see who is looking. */
export function safeThumbnail(v: unknown): string | null {
  if (typeof v !== "string") return null;
  try {
    const url = new URL(v);
    const ours =
      url.hostname === "mintgarden.io" || url.hostname.endsWith(".mintgarden.io");
    return url.protocol === "https:" && ours ? url.toString() : null;
  } catch {
    return null;
  }
}

export function parseNft(item: unknown): ChiaNft | null {
  if (typeof item !== "object" || item === null) return null;
  const n = item as Record<string, unknown>;
  if (typeof n.encoded_id !== "string" || !/^nft1[02-9ac-hj-np-z]{58}$/.test(n.encoded_id))
    return null;
  const hidden =
    n.is_blocked === true ||
    n.sensitive_content === true ||
    n.collection_blocked_content === true ||
    n.collection_sensitive_content === true;
  return {
    contract: n.encoded_id,
    tokenId: "",
    name: text(n.name),
    collection: text(n.collection_name),
    image: hidden ? null : safeThumbnail(n.thumbnail_uri),
  };
}

async function nftsAt(base: string, puzzleHash: string): Promise<ChiaNft[]> {
  const out: ChiaNft[] = [];
  let cursor = "";
  for (let page = 0; page < MAX_PAGES; page++) {
    const res = await fetch(
      `${base}/address/${puzzleHash}/nfts?type=owned&size=${PAGE_SIZE}` +
        (cursor ? `&page=${encodeURIComponent(cursor)}` : ""),
      {
        headers: { Accept: "application/json" },
        signal: AbortSignal.timeout(TIMEOUT_MS),
        next: { revalidate: 60 },
      }
    );
    // An address that never held an NFT is unknown to the index.
    if (res.status === 404) return out;
    if (!res.ok) throw new Error(`NFT index answered HTTP ${res.status}`);
    const json = (await res.json()) as { items?: unknown; next?: unknown };
    if (!Array.isArray(json.items)) throw new Error("NFT index answer malformed");
    for (const item of json.items) {
      const nft = parseNft(item);
      if (nft) out.push(nft);
    }
    // `next` is set on the last page too; a short page is the end.
    if (json.items.length < PAGE_SIZE || typeof json.next !== "string") break;
    cursor = json.next;
  }
  return out;
}

/** Every NFT at these addresses. `failed` counts addresses not read, so a
 *  lookup that failed is never shown as "no NFTs". */
export async function readChiaNfts(
  env: "mainnet" | "testnet",
  puzzleHashes: string[]
): Promise<{ nfts: ChiaNft[]; failed: number }> {
  const byId = new Map<string, ChiaNft>();
  let failed = 0;
  for (let i = 0; i < puzzleHashes.length; i += PARALLEL) {
    const results = await Promise.allSettled(
      puzzleHashes.slice(i, i + PARALLEL).map((ph) => nftsAt(API[env], ph))
    );
    for (const r of results) {
      if (r.status === "fulfilled") r.value.forEach((n) => byId.set(n.contract, n));
      else failed += 1;
    }
  }
  return { nfts: Array.from(byId.values()), failed };
}
