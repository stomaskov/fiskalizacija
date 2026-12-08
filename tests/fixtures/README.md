# Fixtures

Real certificates and a real CIS reply, so the verification tests run against what CIS sends
rather than against what this library's own code produces.

- `cis-reply-2025-12-12.xml`: a production CIS reply to a receipt, captured on 12 December
  2025 and signed by the `fiskalcis` certificate of September 2024 (issued by Fina RDC 2020,
  RSA-SHA1, inclusive C14N). It is byte for byte `priv/examples/response.xml` from
  [sa-hr/ex_fiskal](https://github.com/sa-hr/ex_fiskal) at commit `79d53cd809e2`,
  Copyright (c) 2024 Pametno Računovodstvo d.o.o., MIT licence. Its bytes must not change:
  the signature covers them.
- `fiskalcis-2026-08.pem`: the `fiskalcis` certificate the tax administration published on
  31 August 2026, valid until August 2028.
- `cis.porezna-uprava.hr-2025-12.pem` and `cis.porezna-uprava.hr-2026-12.pem`: the CIS server
  certificates of 18 December 2025 and of 2 December 2026, the second installed on
  17 December 2026.

The certificates are from the tax administration's download page,
<https://porezna.gov.hr/fiskalizacija/gotovinski-racuni/tehnicki-podaci/o/certifikati-za-preuzimanje>.
