<?php

namespace Nticaric\Fiskalizacija;

/**
 *
 * PHP API za fiskalizaciju računa
 *
 * @version 1.0
 * @author Nenad Tičarić <nticaric@gmail.com>
 * @project Fiskalizacija
 */

use DOMDocument;
use DOMElement;
use Exception;
use InvalidArgumentException;
use OpenSSLAsymmetricKey;

class Fiskalizacija
{
    /**
     * Seconds allowed for the whole CIS round trip.
     *
     * Was 5, which is the dangerous kind of too-short: when it fires on a reply that is
     * already on the wire, CIS has recorded the receipt and issued a JIR that the caller
     * never receives. The caller then re-sends the same receipt number and CIS issues a
     * second JIR for it. Give the service room to answer instead.
     */
    public const DEFAULT_TIMEOUT = 30;

    /** Seconds allowed to establish the connection. Failing to connect is cheap to retry. */
    public const DEFAULT_CONNECT_TIMEOUT = 10;

    /**
     * The directory of FINA's CA bundles, which holds no hashed certificate files. It is
     * passed as curl's CA directory so that only the bundle is trusted; see curlOptions().
     */
    public const CA_DIRECTORY = __DIR__ . '/../resources/ca';

    /** FINA's production CAs: the issuers of cis.porezna-uprava.hr and fiskalcis. */
    public const PRODUCTION_CA_FILE = self::CA_DIRECTORY . '/fina-production.pem';

    /** FINA's demo CAs: the issuers of cistest.apis-it.hr and fiskalcistest. */
    public const DEMO_CA_FILE = self::CA_DIRECTORY . '/fina-demo.pem';

    /** The tax administration's OIB, which the production fiskalcis certificate carries. */
    public const TAX_ADMINISTRATION_ORGANIZATION_ID = 'HR18683136487';

    public array $certificate;
    private string $security;
    private string $url = "https://cis.porezna-uprava.hr:8449/FiskalizacijaService";
    private OpenSSLAsymmetricKey|false $privateKeyResource;
    private array|false $publicCertificateData;
    private int $timeout = self::DEFAULT_TIMEOUT;
    public ?string $signedInfoSignature = null;
    private int $connectTimeout = self::DEFAULT_CONNECT_TIMEOUT;
    private string $caFile = self::PRODUCTION_CA_FILE;
    private bool $verifyServer = true;
    private bool $demo = false;

    public function __construct($path, $pass, $security = 'SSL', $demo = false)
    {
        if ($demo == true) {
            $this->url = "https://cistest.apis-it.hr:8449/FiskalizacijaServiceTest";
            $this->caFile = self::DEMO_CA_FILE;
            $this->demo = true;
        }
        $this->setCertificate($path, $pass);
        $this->privateKeyResource = openssl_pkey_get_private($this->certificate['pkey'], $pass);
        $this->publicCertificateData = openssl_x509_parse($this->certificate['cert']);
        $this->security = $security;
    }

    public function setCertificate($path, $pass)
    {
        $certificate = [];
        $pkcs12 = $this->readCertificateFromDisk($path);
        openssl_pkcs12_read($pkcs12, $certificate, $pass);
        $this->certificate = $certificate;
    }

    public function readCertificateFromDisk($path)
    {
        $cert = @file_get_contents($path);
        if (false === $cert) {
            throw new Exception("Ne mogu procitati certifikat sa lokacije: " .
                $path, 1);
        }
        return $cert;
    }

    public function getPrivateKey()
    {
        return $this->certificate['pkey'];
    }

    public function signXML($XMLRequest): bool|string
    {
        $XMLRequestDOMDoc = new DOMDocument();
        $XMLRequestDOMDoc->loadXML($XMLRequest);

        $canonical = $XMLRequestDOMDoc->C14N();
        $DigestValue = base64_encode(hash('sha256', $canonical, true));

        $rootElem = $XMLRequestDOMDoc->documentElement;

        $SignatureNode = $rootElem->appendChild(new DOMElement('Signature'));
        $SignatureNode->setAttribute('xmlns', 'http://www.w3.org/2000/09/xmldsig#');

        $SignedInfoNode = $SignatureNode->appendChild(new DOMElement('SignedInfo'));
        $SignedInfoNode->setAttribute('xmlns', 'http://www.w3.org/2000/09/xmldsig#');

        $CanonicalizationMethodNode = $SignedInfoNode->appendChild(new DOMElement('CanonicalizationMethod'));
        $CanonicalizationMethodNode->setAttribute('Algorithm', 'http://www.w3.org/2001/10/xml-exc-c14n#');

        $SignatureMethodNode = $SignedInfoNode->appendChild(new DOMElement('SignatureMethod'));
        $SignatureMethodNode->setAttribute('Algorithm', 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256');

        $ReferenceNode = $SignedInfoNode->appendChild(new DOMElement('Reference'));
        $ReferenceNode->setAttribute('URI', sprintf('#%s', $XMLRequestDOMDoc->documentElement->getAttribute('Id')));

        $TransformsNode = $ReferenceNode->appendChild(new DOMElement('Transforms'));

        $Transform1Node = $TransformsNode->appendChild(new DOMElement('Transform'));
        $Transform1Node->setAttribute('Algorithm', 'http://www.w3.org/2000/09/xmldsig#enveloped-signature');

        $Transform2Node = $TransformsNode->appendChild(new DOMElement('Transform'));
        $Transform2Node->setAttribute('Algorithm', 'http://www.w3.org/2001/10/xml-exc-c14n#');

        $DigestMethodNode = $ReferenceNode->appendChild(new DOMElement('DigestMethod'));
        $DigestMethodNode->setAttribute('Algorithm', 'http://www.w3.org/2001/04/xmlenc#sha256');

        $ReferenceNode->appendChild(new DOMElement('DigestValue', $DigestValue));

        $SignedInfoNode = $XMLRequestDOMDoc->getElementsByTagName('SignedInfo')->item(0);

        $X509Issuer = $this->publicCertificateData['issuer'];
        if (isset($X509Issuer['OU'])) {
            $X509IssuerName = sprintf('OU=%s,O=%s,C=%s', $X509Issuer['OU'], $X509Issuer['O'], $X509Issuer['C']);
        } elseif (isset($X509Issuer['CN'])) {
            $X509IssuerName = sprintf('O=%s,C=%s,CN=%s', $X509Issuer['O'], $X509Issuer['C'], $X509Issuer['CN']);
        } else {
            $X509IssuerName = sprintf('OU=%s,O=%s,C=%s', $X509Issuer['OU'], $X509Issuer['O'], $X509Issuer['C']);
        }
        $X509IssuerSerial = $this->publicCertificateData['serialNumber'];

        $publicCertificatePureString = str_replace('-----BEGIN CERTIFICATE-----', '', $this->certificate['cert']);
        $publicCertificatePureString = str_replace('-----END CERTIFICATE-----', '', $publicCertificatePureString);

        $this->signedInfoSignature = null;
        $signedInfoSignature = null;

        if (!openssl_sign($SignedInfoNode->C14N(true), $signedInfoSignature, $this->privateKeyResource, OPENSSL_ALGO_SHA256)) {
            throw new Exception('Unable to sign the request');
        }
        $this->signedInfoSignature = $signedInfoSignature;

        $SignatureNode = $XMLRequestDOMDoc->getElementsByTagName('Signature')->item(0);
        $SignatureValueNode = new DOMElement('SignatureValue', base64_encode($this->signedInfoSignature));
        $SignatureNode->appendChild($SignatureValueNode);

        $KeyInfoNode = $SignatureNode->appendChild(new DOMElement('KeyInfo'));

        $X509DataNode = $KeyInfoNode->appendChild(new DOMElement('X509Data'));
        $X509CertificateNode = new DOMElement('X509Certificate', $publicCertificatePureString);
        $X509DataNode->appendChild($X509CertificateNode);

        $X509IssuerSerialNode = $X509DataNode->appendChild(new DOMElement('X509IssuerSerial'));

        $X509IssuerNameNode = new DOMElement('X509IssuerName', $X509IssuerName);
        $X509IssuerSerialNode->appendChild($X509IssuerNameNode);

        // X509SerialNumber integer overflow fix
        if (str_starts_with($X509IssuerSerial, '0x')) {
            $hex = substr($X509IssuerSerial, 2);
            $newX509IssuerSerial = '';
            $len = strlen($hex);
            for ($i = 1; $i <= $len; $i++) {
                $newX509IssuerSerial = bcadd($newX509IssuerSerial, bcmul(strval(hexdec($hex[$i - 1])), bcpow('16', strval($len - $i))));
            }
            $X509IssuerSerial = $newX509IssuerSerial;
        }
        $X509SerialNumberNode = new DOMElement('X509SerialNumber', $X509IssuerSerial);
        $X509IssuerSerialNode->appendChild($X509SerialNumberNode);

        $envelope = new DOMDocument();

        $envelope->loadXML('<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/">
		    <soapenv:Body></soapenv:Body>
		</soapenv:Envelope>');

        $envelope->encoding = 'UTF-8';
        $envelope->version = '1.0';
        $XMLRequestType = $XMLRequestDOMDoc->documentElement->localName;
        $XMLRequestTypeNode = $XMLRequestDOMDoc->getElementsByTagName($XMLRequestType)->item(0);
        $XMLRequestTypeNode = $envelope->importNode($XMLRequestTypeNode, true);

        $envelope->getElementsByTagName('Body')->item(0)->appendChild($XMLRequestTypeNode);
        return $envelope->saveXML();
    }

    public function plainXML($XMLRequest)
    {
        $XMLRequestDOMDoc = new DOMDocument();
        $XMLRequestDOMDoc->loadXML($XMLRequest);

        $envelope = new DOMDocument();

        $envelope->loadXML('<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/">
		    <soapenv:Body></soapenv:Body>
		</soapenv:Envelope>');

        $envelope->encoding = 'UTF-8';
        $envelope->version = '1.0';
        $XMLRequestType = $XMLRequestDOMDoc->documentElement->localName;
        $XMLRequestTypeNode = $XMLRequestDOMDoc->getElementsByTagName($XMLRequestType)->item(0);
        $XMLRequestTypeNode = $envelope->importNode($XMLRequestTypeNode, true);

        $envelope->getElementsByTagName('Body')->item(0)->appendChild($XMLRequestTypeNode);
        return $envelope->saveXML();
    }

    /**
     * Override the CIS timeouts, in seconds. Callers run under their own schedules and
     * lock windows, so this is tunable without a package release.
     */
    public function setTimeouts(int $timeout, ?int $connectTimeout = null): void
    {
        $this->timeout = $timeout;

        if ($connectTimeout !== null) {
            $this->connectTimeout = $connectTimeout;
        }
    }

    /**
     * Stop checking that CIS's server certificate was issued by FINA. This is how every
     * release before 1.0.11 connected: curl then accepts any certificate that names the CIS
     * host, a self-signed one included, so anyone on the network path can answer in CIS's
     * place and hand back a JIR the tax administration never issued.
     *
     * It exists for one case: CIS presenting a certificate from a CA that this release does
     * not ship. Every request then fails, and nothing is fiscalized until a release adds the
     * CA. Turn verification back on with that release.
     */
    public function disableServerVerification(): void
    {
        $this->verifyServer = false;
    }

    /**
     * The curl options for one CIS request. Separate from sendSoap() so the transport
     * settings can be asserted without making a network call.
     */
    public function curlOptions($payload): array
    {
        $options = array(
            CURLOPT_URL => $this->url,
            CURLOPT_CONNECTTIMEOUT => $this->connectTimeout,
            CURLOPT_TIMEOUT => $this->timeout,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_POST => true,
            CURLOPT_POSTFIELDS => $payload,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_SSL_VERIFYPEER => $this->verifyServer,
        );

        if ($this->verifyServer) {
            // FINA's CAs and nothing else. CAINFO alone is not enough: curl also reads its
            // default CA directory (/etc/ssl/certs on Debian and Ubuntu), so any public CA
            // could vouch for the CIS host. CA_DIRECTORY holds no hashed certificate files,
            // so passing it as the directory replaces that default with nothing.
            $options[CURLOPT_CAINFO] = $this->caFile;
            $options[CURLOPT_CAPATH] = self::CA_DIRECTORY;
        }

        return $options;
    }

    public function sendSoap($payload)
    {
        $ch = curl_init();

        $options = $this->curlOptions($payload);

        switch ($this->security) {
            case 'SSL':
                break;
            case 'TLS':
                curl_setopt($ch, CURLOPT_SSLVERSION, 6);
                break;
            default:
                throw new InvalidArgumentException(
                    'Treći parametar konstruktora klase Fiskalizacija mora biti SSL ili TLS!'
                );
        }

        curl_setopt_array($ch, $options);

        $response = curl_exec($ch);
        $code = curl_getinfo($ch, CURLINFO_HTTP_CODE);

        if ($response) {
            return $this->parseResponse($response, $code);
        }

        // Typed, and carrying the curl error code, so the caller can tell a request that
        // provably never reached CIS from one that may have been accepted before the
        // connection failed. Re-sending the latter is what mints a second JIR for one
        // receipt. The request size is what separates a timeout before anything was sent
        // from one during the reply, since curl reports both as the same errno; see
        // TransportException.
        $error = curl_error($ch);
        $errno = curl_errno($ch);
        $requestSize = curl_getinfo($ch, CURLINFO_REQUEST_SIZE);

        throw new TransportException($error, $errno, is_int($requestSize) ? $requestSize : null);
    }

    public function parseResponse($response, $code = 4)
    {
        $DOMResponse = new DOMDocument();
        $DOMResponse->loadXML($response);
        if ($code === 200) {

            $uuid = $DOMResponse->getElementsByTagName('IdPoruke')->item(0)->nodeValue;
            $dateTime = $DOMResponse->getElementsByTagName('DatumVrijeme')->item(0)->nodeValue;
            $jir = $DOMResponse->getElementsByTagName('Jir')->item(0)->nodeValue;

            // Reported, never enforced. CIS has recorded the receipt by the time this reply
            // exists, so a caller that discarded the JIR over a failed check and sent the
            // receipt again would get a second JIR for it. See ReplySignature.
            $signatureProblem = $this->replySignature()->check($DOMResponse, time());

            return [
                'header' => [
                    'uuid' => $uuid,
                    'dateTime' => $dateTime,
                ],
                'jir' => $jir,
                'signature' => [
                    'verified' => $signatureProblem === null,
                    'problem' => $signatureProblem,
                ],
            ];
        } else {

            $SifraGreske = $DOMResponse->getElementsByTagName('SifraGreske')->item(0);
            $PorukaGreske = $DOMResponse->getElementsByTagName('PorukaGreske')->item(0);

            if ($SifraGreske && $PorukaGreske) {
                throw new Exception(sprintf('%s: %s', $SifraGreske->nodeValue, $PorukaGreske->nodeValue));
            } else {
                throw new Exception(print_r($response, true), $code);
            }
        }

    }

    public function getUrl()
    {
        return $this->url;
    }

    /**
     * Built for each reply rather than in the constructor, so an instance created without
     * running the constructor, as a test double often is, still parses replies.
     */
    private function replySignature(): ReplySignature
    {
        if ($this->demo) {
            // Only the name is checked in demo mode: which organization FINA's demo
            // fiskalcistest certificate names has not been checked against a real one.
            return new ReplySignature(self::DEMO_CA_FILE, 'fiskalcistest', null);
        }

        return new ReplySignature(self::PRODUCTION_CA_FILE, 'fiskalcis', self::TAX_ADMINISTRATION_ORGANIZATION_ID);
    }
}
