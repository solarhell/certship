import { create } from "@bufbuild/protobuf";
import type { Client } from "@connectrpc/connect";
import {
  CertificateService,
  ListCertificatesRequestSchema,
  type CertificateItem,
} from "@buf/certship_api.bufbuild_es/certship/v1/certificate_pb";

const PAGE_LIMIT = BigInt(100);

export async function fetchAllCertificates(
  client: Client<typeof CertificateService>,
): Promise<CertificateItem[]> {
  const all: CertificateItem[] = [];
  let cursor: string | undefined;

  while (true) {
    const res = await client.listCertificates(
      create(ListCertificatesRequestSchema, {
        limit: PAGE_LIMIT,
        ...(cursor ? { cursor } : {}),
      }),
    );
    all.push(...res.certificates);
    if (!res.hasMore || !res.nextCursor) {
      break;
    }
    cursor = res.nextCursor;
  }

  return all;
}
