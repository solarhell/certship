import { create } from "@bufbuild/protobuf";
import type { Client } from "@connectrpc/connect";
import {
  CertificateService,
  ListCertificatesRequestSchema,
  type CertificateItem,
} from "@buf/certship_api.bufbuild_es/certship/v1/certificate_pb";

const PAGE_LIMIT = BigInt(100);

export interface CertificateSnapshot {
  items: CertificateItem[];
  observedAt: string;
  fromCache: boolean;
  coverageComplete: boolean;
}

export async function fetchCertificatesSnapshot(
  client: Client<typeof CertificateService>,
  forceRefresh = false,
): Promise<CertificateSnapshot> {
  const all: CertificateItem[] = [];
  let cursor: string | undefined;
  let observedAt = "";
  let fromCache = false;
  let coverageComplete = true;

  while (true) {
    const res = await client.listCertificates(
      create(ListCertificatesRequestSchema, {
        limit: PAGE_LIMIT,
        ...(cursor ? { cursor } : {}),
        ...(forceRefresh && !cursor ? { forceRefresh: true } : {}),
      }),
    );
    if (!cursor) {
      observedAt = res.observedAt;
      fromCache = res.fromCache;
      coverageComplete = res.coverageComplete;
    }
    all.push(...res.certificates);
    if (!res.hasMore || !res.nextCursor) {
      break;
    }
    cursor = res.nextCursor;
  }

  return {
    items: all,
    observedAt,
    fromCache,
    coverageComplete,
  };
}

export async function fetchAllCertificates(
  client: Client<typeof CertificateService>,
  forceRefresh = false,
): Promise<CertificateItem[]> {
  const snapshot = await fetchCertificatesSnapshot(client, forceRefresh);
  return snapshot.items;
}
