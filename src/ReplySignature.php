<?php

namespace Nticaric\Fiskalizacija;

use DOMDocument;
use DOMElement;
use DOMNode;
use DOMXPath;
use Throwable;

/**
 * Checks the XML signature on a CIS reply, the step the technical specification gives the
 * business's system: it "zaprima poruku odgovora i provjerava elektronički potpis s javnim
 * ključem aplikativnog certifikata fiskalcis".
 *
 * The signing certificate is the one the reply carries. It is accepted only if a CA in the
 * bundle issued it, it is valid at the time given, and its subject names the expected signer.
 * No copy of fiskalcis is kept, so replacing it (last done in August 2026) needs no release.
 *
 * check() never throws. It returns null for a verified reply, and otherwise the first problem
 * it found. A caller must not reject the reply over that problem: by the time a reply exists,
 * CIS has recorded the receipt, and sending it again would get it a second JIR.
 */
final class ReplySignature
{
    private const DSIG = 'http://www.w3.org/2000/09/xmldsig#';
    private const SOAP = 'http://schemas.xmlsoap.org/soap/envelope/';

    private const C14N = 'http://www.w3.org/TR/2001/REC-xml-c14n-20010315';
    private const EXCLUSIVE_C14N = 'http://www.w3.org/2001/10/xml-exc-c14n#';
    private const ENVELOPED = 'http://www.w3.org/2000/09/xmldsig#enveloped-signature';

    /** CIS signed its replies with RSA-SHA1 at least until December 2025. */
    private const SIGNATURE_METHODS = [
        'http://www.w3.org/2000/09/xmldsig#rsa-sha1' => OPENSSL_ALGO_SHA1,
        'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256' => OPENSSL_ALGO_SHA256,
    ];

    private const DIGEST_METHODS = [
        'http://www.w3.org/2000/09/xmldsig#sha1' => 'sha1',
        'http://www.w3.org/2001/04/xmlenc#sha256' => 'sha256',
    ];

    /** @var string[]|null The bundle's certificates, read on first use. */
    private ?array $authorities = null;

    /**
     * @param string      $caFile                 PEM bundle of the CAs that may issue the signer.
     * @param string      $commonName             The signer's CN: fiskalcis, or fiskalcistest.
     * @param string|null $organizationIdentifier The signer's organizationIdentifier, or null not to check it.
     */
    public function __construct(
        private string $caFile,
        private string $commonName,
        private ?string $organizationIdentifier
    ) {
    }

    /** Null when the reply's signature is verified at $at (a Unix time), otherwise why not. */
    public function check(DOMDocument $reply, int $at): ?string
    {
        try {
            return $this->problem($reply, $at);
        } catch (Throwable $e) {
            return 'the check itself failed: ' . $e->getMessage();
        }
    }

    /** Null when $pem may sign a CIS reply at $at, otherwise why not. */
    public function signerProblem(string $pem, int $at): ?string
    {
        $certificate = @openssl_x509_parse($pem);
        if ($certificate === false) {
            return 'the signing certificate cannot be read';
        }

        $subject = $certificate['subject'] ?? [];
        $commonName = $subject['CN'] ?? '';
        if ($commonName !== $this->commonName) {
            // An array when the subject has more than one CN, which fiskalcis never has.
            $names = is_array($commonName) ? implode(', ', $commonName) : $commonName;

            return sprintf('the reply is signed by "%s", not %s', $names, $this->commonName);
        }

        if ($this->organizationIdentifier !== null
            && ($subject['organizationIdentifier'] ?? null) !== $this->organizationIdentifier) {
            return 'the signing certificate does not name ' . $this->organizationIdentifier;
        }

        if (!$this->isValidAt($certificate, $at)) {
            return 'the signing certificate is not valid at ' . gmdate('Y-m-d H:i:s', $at) . ' UTC';
        }

        $keyUsage = $certificate['extensions']['keyUsage'] ?? null;
        if ($keyUsage !== null && !str_contains($keyUsage, 'Digital Signature')) {
            return 'the signing certificate is not for signatures';
        }

        foreach ($this->authorities() as $authority) {
            $key = @openssl_pkey_get_public($authority);
            if ($key === false || @openssl_x509_verify($pem, $key) !== 1) {
                continue;
            }

            return $this->isValidAt(openssl_x509_parse($authority), $at)
                ? null
                : 'the CA that issued the signing certificate is not valid at ' . gmdate('Y-m-d H:i:s', $at) . ' UTC';
        }

        return 'the signing certificate was not issued by a trusted FINA CA';
    }

    private function problem(DOMDocument $reply, int $at): ?string
    {
        $xpath = new DOMXPath($reply);
        $xpath->registerNamespace('ds', self::DSIG);
        $xpath->registerNamespace('soap', self::SOAP);

        $signatures = $xpath->query('//ds:Signature');
        if ($signatures->length !== 1) {
            return $signatures->length === 0 ? 'the reply is not signed' : 'the reply has more than one signature';
        }
        $signature = $signatures->item(0);

        // What is signed must be the reply itself: the first element of the SOAP body, with
        // the signature inside it. Anything looser lets a signed element sit beside the
        // content a caller actually reads.
        $signed = $signature->parentNode;
        $body = $xpath->query('/soap:Envelope/soap:Body')->item(0);
        if (!$signed instanceof DOMElement || $body === null || $body->firstElementChild !== $signed) {
            return 'the signature is not on the reply element';
        }

        $signedInfo = $this->only($xpath, 'ds:SignedInfo', $signature);
        $reference = $signedInfo === null ? null : $this->only($xpath, 'ds:Reference', $signedInfo);
        if ($reference === null) {
            return 'the signature does not have one SignedInfo with one Reference';
        }

        $id = $signed->getAttribute('Id');
        if ($id === '' || $reference->getAttribute('URI') !== '#' . $id || $this->elementsWithId($xpath, $id) !== 1) {
            return 'the signature does not refer to the reply element';
        }

        // The JIR a caller reads is the document's first Jir, so that one must be signed.
        $jir = $reply->getElementsByTagName('Jir')->item(0);
        if ($jir !== null && (!$this->isInside($jir, $signed) || $this->isInside($jir, $signature))) {
            return 'the JIR is outside the signed reply';
        }

        $transforms = [];
        foreach ($xpath->query('ds:Transforms/ds:Transform', $reference) as $transform) {
            $transforms[] = $transform->getAttribute('Algorithm');
        }
        if ($transforms === [self::ENVELOPED]) {
            $referenceC14n = self::C14N;
        } elseif (count($transforms) === 2 && $transforms[0] === self::ENVELOPED
            && in_array($transforms[1], [self::C14N, self::EXCLUSIVE_C14N], true)) {
            $referenceC14n = $transforms[1];
        } else {
            return 'unsupported transforms: ' . implode(', ', $transforms);
        }

        $digestMethod = $this->only($xpath, 'ds:DigestMethod', $reference)?->getAttribute('Algorithm');
        $digestAlgorithm = self::DIGEST_METHODS[$digestMethod] ?? null;
        if ($digestAlgorithm === null) {
            return 'unsupported digest method: ' . $digestMethod;
        }

        $c14nMethod = $this->only($xpath, 'ds:CanonicalizationMethod', $signedInfo)?->getAttribute('Algorithm');
        if (!in_array($c14nMethod, [self::C14N, self::EXCLUSIVE_C14N], true)) {
            return 'unsupported canonicalization: ' . $c14nMethod;
        }

        $signatureMethod = $this->only($xpath, 'ds:SignatureMethod', $signedInfo)?->getAttribute('Algorithm');
        $signatureAlgorithm = self::SIGNATURE_METHODS[$signatureMethod] ?? null;
        if ($signatureAlgorithm === null) {
            return 'unsupported signature method: ' . $signatureMethod;
        }

        $certificates = $xpath->query('ds:KeyInfo/ds:X509Data/ds:X509Certificate', $signature);
        if ($certificates->length !== 1) {
            return 'the signature does not carry one certificate';
        }
        $pem = "-----BEGIN CERTIFICATE-----\n"
            . chunk_split((string) preg_replace('/\s+/', '', $certificates->item(0)->textContent), 64, "\n")
            . "-----END CERTIFICATE-----\n";

        $signerProblem = $this->signerProblem($pem, $at);
        if ($signerProblem !== null) {
            return $signerProblem;
        }

        $signatureValue = $this->base64($this->only($xpath, 'ds:SignatureValue', $signature));
        $signedBytes = $signedInfo->C14N($c14nMethod === self::EXCLUSIVE_C14N, false);
        if ($signatureValue === null || @openssl_verify($signedBytes, $signatureValue, $pem, $signatureAlgorithm) !== 1) {
            return 'the signature does not match the signed information';
        }

        // The enveloped-signature transform: the reply element without the signature in it.
        $content = $signed->C14N($referenceC14n === self::EXCLUSIVE_C14N, false, [
            'query' => '(.//. | .//@* | .//namespace::*)[not(ancestor-or-self::ds:Signature)]',
            'namespaces' => ['ds' => self::DSIG],
        ]);
        $digestValue = $this->base64($this->only($xpath, 'ds:DigestValue', $reference));
        if ($content === false || $digestValue === null || !hash_equals(hash($digestAlgorithm, $content, true), $digestValue)) {
            return 'the reply was changed after it was signed';
        }

        return null;
    }

    /** The one child element matching $query under $parent, or null if there is not exactly one. */
    private function only(DOMXPath $xpath, string $query, DOMNode $parent): ?DOMElement
    {
        $nodes = $xpath->query($query, $parent);

        return $nodes->length === 1 ? $nodes->item(0) : null;
    }

    private function elementsWithId(DOMXPath $xpath, string $id): int
    {
        $count = 0;
        foreach ($xpath->query('//@Id') as $attribute) {
            if ($attribute->value === $id) {
                $count++;
            }
        }

        return $count;
    }

    private function isInside(DOMNode $node, DOMNode $ancestor): bool
    {
        for ($parent = $node->parentNode; $parent !== null; $parent = $parent->parentNode) {
            if ($parent === $ancestor) {
                return true;
            }
        }

        return false;
    }

    private function base64(?DOMElement $element): ?string
    {
        if ($element === null) {
            return null;
        }

        $bytes = base64_decode((string) preg_replace('/\s+/', '', $element->textContent), true);

        return $bytes === false ? null : $bytes;
    }

    private function isValidAt(array $certificate, int $at): bool
    {
        return $at >= $certificate['validFrom_time_t'] && $at <= $certificate['validTo_time_t'];
    }

    /** @return string[] */
    private function authorities(): array
    {
        if ($this->authorities === null) {
            $bundle = @file_get_contents($this->caFile);
            preg_match_all('/-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----/s', (string) $bundle, $matches);
            $this->authorities = $matches[0];
        }

        return $this->authorities;
    }
}
