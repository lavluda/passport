<?php

// Usage: php interop.php sign|verify <vendor/autoload.php> <key file> [token]
// Signs or checks an access token with league/oauth2-server, as Passport does.
require $argv[2];

use Laravel\Passport\Bridge\AccessToken;
use Laravel\Passport\Bridge\Client;
use Laravel\Passport\Bridge\Scope;
use League\OAuth2\Server\AuthorizationValidators\BearerTokenValidator;
use League\OAuth2\Server\CryptKey;
use League\OAuth2\Server\Entities\AccessTokenEntityInterface;
use League\OAuth2\Server\Entities\ClientEntityInterface;
use League\OAuth2\Server\Repositories\AccessTokenRepositoryInterface;
use Nyholm\Psr7\ServerRequest;

$key = new CryptKey(file_get_contents($argv[3]), null, false);

if ($argv[1] === 'sign') {
    $token = new AccessToken('42', [new Scope('read')], new Client('7', 'Example', []));
    $token->setIdentifier('php-token');
    $token->setExpiryDateTime(new DateTimeImmutable('+1 hour'));
    $token->setPrivateKey($key);
    echo $token->toString();
    exit;
}

$tokens = new class implements AccessTokenRepositoryInterface
{
    public function getNewToken(ClientEntityInterface $clientEntity, array $scopes, ?string $userIdentifier = null): AccessTokenEntityInterface
    {
        throw new LogicException;
    }

    public function persistNewAccessToken(AccessTokenEntityInterface $accessTokenEntity): void {}

    public function revokeAccessToken(string $tokenId): void {}

    public function isAccessTokenRevoked(string $tokenId): bool
    {
        return false;
    }
};
$validator = new BearerTokenValidator($tokens);
$validator->setPublicKey($key);
$request = $validator->validateAuthorization(new ServerRequest('GET', '/', ['Authorization' => 'Bearer '.$argv[4]]));
echo json_encode(array_values($request->getAttributes()));
