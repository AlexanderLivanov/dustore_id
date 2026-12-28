<?php

namespace App\Services;

use Symfony\Component\Serializer\Normalizer\AbstractObjectNormalizer;
use Webauthn\AttestationStatement\AttestationStatementSupportManager;
use Webauthn\AttestationStatement\NoneAttestationStatementSupport;
use Webauthn\AuthenticatorAttestationResponseValidator;
use Webauthn\AuthenticatorAssertionResponseValidator;
use Webauthn\AuthenticatorSelectionCriteria;
use Webauthn\CeremonyStep\CeremonyStepManagerFactory;
use Webauthn\Denormalizer\WebauthnSerializerFactory;
use Webauthn\PublicKeyCredential;
use Webauthn\PublicKeyCredentialCreationOptions;
use Webauthn\PublicKeyCredentialParameters;
use Webauthn\PublicKeyCredentialRequestOptions;
use Webauthn\PublicKeyCredentialRpEntity;
use Webauthn\PublicKeyCredentialUserEntity;

class PasskeyService
{
    private array $config;
    private $serializer;
    private $creationCeremony;
    private $requestCeremony;

    public function __construct()
    {
        $this->config = require __DIR__ . '/../../config/webauthn.php';

        $attestationManager = AttestationStatementSupportManager::create([
            NoneAttestationStatementSupport::create()
        ]);

        $this->serializer = (new WebauthnSerializerFactory($attestationManager))->create();

        $factory = new CeremonyStepManagerFactory();
        $factory->setSecuredRelyingPartyId([$this->config['rp_id']]);
        $factory->setAllowedOrigins([$this->config['origin']], false);
        $factory->setAttestationStatementSupportManager($attestationManager);

        $this->creationCeremony = $factory->creationCeremony(
            [$this->config['origin']],
            false
        );

        $this->requestCeremony = $factory->requestCeremony(
            [$this->config['origin']],
            false
        );
    }

    public function createRegistrationOptions(
        int $userId,
        string $email,
        string $displayName,
        string $userHandle
    ): string {
        $rp = PublicKeyCredentialRpEntity::create(
            $this->config['rp_name'],
            $this->config['rp_id']
        );

        $user = PublicKeyCredentialUserEntity::create(
            $email,
            $userHandle,
            $displayName
        );

        $challenge = random_bytes(32);

        $parameters = [
            PublicKeyCredentialParameters::create('public-key', -7),
            PublicKeyCredentialParameters::create('public-key', -257)
        ];

        $selection = AuthenticatorSelectionCriteria::create(
            null,
            'required',
            'required'
        );

        $options = PublicKeyCredentialCreationOptions::create(
            $rp,
            $user,
            $challenge,
            $parameters,
            $selection,
            'none',
            [],
            $this->config['timeout']
        );

        return $this->serializer->serialize(
            $options,
            'json',
            [AbstractObjectNormalizer::SKIP_NULL_VALUES => true]
        );
    }

    public function createAuthenticationOptions(): string
    {
        $challenge = random_bytes(32);

        $options = PublicKeyCredentialRequestOptions::create(
            $challenge,
            $this->config['rp_id'],
            [],
            'required',
            $this->config['timeout']
        );

        return $this->serializer->serialize(
            $options,
            'json',
            [AbstractObjectNormalizer::SKIP_NULL_VALUES => true]
        );
    }

    public function verifyRegistration(
        string $responseJson,
        string $optionsJson
    ): \Webauthn\CredentialRecord {
        $credential = $this->serializer->deserialize(
            $responseJson,
            PublicKeyCredential::class,
            'json'
        );

        $options = $this->serializer->deserialize(
            $optionsJson,
            PublicKeyCredentialCreationOptions::class,
            'json'
        );

        $validator = AuthenticatorAttestationResponseValidator::create(
            $this->creationCeremony
        );

        return $validator->check(
            $credential->response,
            $options,
            $this->config['origin']
        );
    }

    public function verifyAuthentication(
        string $responseJson,
        string $optionsJson,
        \Webauthn\CredentialRecord $credentialRecord,
        string $userHandle
    ): \Webauthn\CredentialRecord {
        $credential = $this->serializer->deserialize(
            $responseJson,
            PublicKeyCredential::class,
            'json'
        );

        $options = $this->serializer->deserialize(
            $optionsJson,
            PublicKeyCredentialRequestOptions::class,
            'json'
        );

        $validator = AuthenticatorAssertionResponseValidator::create(
            $this->requestCeremony
        );

        return $validator->check(
            $credentialRecord,
            $credential->response,
            $options,
            $this->config['origin'],
            $userHandle
        );
    }

    public function serializeCredential(
        \Webauthn\CredentialRecord $credentialRecord
    ): string {
        return $this->serializer->serialize($credentialRecord, 'json');
    }

    public function deserializeCredential(string $credentialData): \Webauthn\CredentialRecord
    {
        return $this->serializer->deserialize(
            $credentialData,
            \Webauthn\CredentialRecord::class,
            'json'
        );
    }

    public function getConfig(): array
    {
        return $this->config;
    }
}