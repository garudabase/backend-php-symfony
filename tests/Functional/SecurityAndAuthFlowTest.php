<?php

declare(strict_types=1);

namespace App\Tests\Functional;

use Doctrine\ORM\EntityManagerInterface;
use Predis\ClientInterface;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;
use Symfony\Component\HttpFoundation\File\UploadedFile;
use Symfony\Component\HttpFoundation\Response;

final class SecurityAndAuthFlowTest extends WebTestCase
{
    public function testOpenApiDocsAndSpecAreAccessibleInTestEnv(): void
    {
        $client = static::createClient();

        $client->request('GET', '/api/doc');
        self::assertResponseIsSuccessful();

        $client->request('GET', '/api/doc.json');
        self::assertResponseIsSuccessful();

        /** @var array{openapi: string, paths: array<string, mixed>} $spec */
        $spec = json_decode((string) $client->getResponse()->getContent(), true, 512, JSON_THROW_ON_ERROR);
        self::assertArrayHasKey('openapi', $spec);
        self::assertArrayHasKey('/api/v1/auth/login', $spec['paths']);
    }

    public function testHealthAndSecurityHeaders(): void
    {
        $client = static::createClient();
        $client->request('GET', '/health/ready');

        self::assertResponseIsSuccessful();
        $response = $client->getResponse();
        self::assertSame('nosniff', $response->headers->get('X-Content-Type-Options'));
        self::assertSame('DENY', $response->headers->get('X-Frame-Options'));
        self::assertNotEmpty($response->headers->get('X-Request-Id'));
    }

    public function testUnauthenticatedRequestReturnsProblemJson(): void
    {
        $client = static::createClient();
        $client->request('GET', '/api/v1/auth/me');

        self::assertResponseStatusCodeSame(Response::HTTP_UNAUTHORIZED);
        self::assertSame('application/problem+json', $client->getResponse()->headers->get('Content-Type'));

        /** @var array{error_code: string, detail: string} $enBody */
        $enBody = json_decode((string) $client->getResponse()->getContent(), true, 512, JSON_THROW_ON_ERROR);
        self::assertSame('auth.token_required', $enBody['error_code']);
        self::assertSame('Authentication token is required.', $enBody['detail']);

        $client->request('GET', '/api/v1/auth/me', [], [], ['HTTP_ACCEPT_LANGUAGE' => 'id']);
        self::assertResponseStatusCodeSame(Response::HTTP_UNAUTHORIZED);

        /** @var array{error_code: string, detail: string} $idBody */
        $idBody = json_decode((string) $client->getResponse()->getContent(), true, 512, JSON_THROW_ON_ERROR);
        self::assertSame('auth.token_required', $idBody['error_code']);
        self::assertSame('Token autentikasi diperlukan.', $idBody['detail']);
    }

    public function testFullAuthRbacAndRefreshReuseRevocationFlow(): void
    {
        $client = static::createClient();
        $container = static::getContainer();

        /** @var EntityManagerInterface $em */
        $em = $container->get(EntityManagerInterface::class);
        $em->getConnection()->executeStatement('TRUNCATE TABLE user_sessions, user_roles, role_permissions, users, roles, permissions, audit_logs CASCADE');

        /** @var ClientInterface $redis */
        $redis = $container->get(ClientInterface::class);
        $redis->flushdb();

        $email = 'enterprise@garudabase.dev';
        $password = 'EnterprisePass123!';

        // 1. Register
        $client->request('POST', '/api/v1/auth/register', [], [], ['CONTENT_TYPE' => 'application/json'], json_encode([
            'email' => $email,
            'password' => $password,
        ], JSON_THROW_ON_ERROR));
        self::assertResponseStatusCodeSame(Response::HTTP_CREATED);

        // 2. Login
        $client->request('POST', '/api/v1/auth/login', [], [], ['CONTENT_TYPE' => 'application/json'], json_encode([
            'email' => $email,
            'password' => $password,
        ], JSON_THROW_ON_ERROR));
        self::assertResponseIsSuccessful();

        /** @var array{access_token: string, refresh_token: string, session_id: string} $tokens */
        $tokens = json_decode((string) $client->getResponse()->getContent(), true, 512, JSON_THROW_ON_ERROR);
        self::assertNotEmpty($tokens['access_token']);
        self::assertNotEmpty($tokens['refresh_token']);

        // 3. Access /me & update profile with Bearer token
        $client->request('GET', '/api/v1/auth/me', [], [], [
            'HTTP_AUTHORIZATION' => 'Bearer '.$tokens['access_token'],
        ]);
        self::assertResponseIsSuccessful();

        $client->request('PATCH', '/api/v1/auth/me', [], [], [
            'CONTENT_TYPE' => 'application/json',
            'HTTP_AUTHORIZATION' => 'Bearer '.$tokens['access_token'],
        ], json_encode(['fullName' => 'Supardi Enterprise'], JSON_THROW_ON_ERROR));
        self::assertResponseIsSuccessful();
        self::assertStringContainsString('Supardi Enterprise', (string) $client->getResponse()->getContent());

        // 3b. Avatar upload: reject invalid file, accept valid PNG
        $badTmp = tempnam(sys_get_temp_dir(), 'bad_');
        self::assertIsString($badTmp);
        file_put_contents($badTmp, '<?php echo "hack"; ?>');
        $client->request('POST', '/api/v1/auth/me/avatar', [], [
            'file' => new UploadedFile($badTmp, 'shell.php', 'application/x-php', null, true),
        ], ['HTTP_AUTHORIZATION' => 'Bearer '.$tokens['access_token']]);
        self::assertResponseStatusCodeSame(Response::HTTP_BAD_REQUEST);
        @unlink($badTmp);

        $pngTmp = tempnam(sys_get_temp_dir(), 'png_');
        self::assertIsString($pngTmp);
        $pngBytes = base64_decode('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=', true);
        self::assertNotFalse($pngBytes);
        file_put_contents($pngTmp, $pngBytes);
        $client->request('POST', '/api/v1/auth/me/avatar', [], [
            'file' => new UploadedFile($pngTmp, 'avatar.png', 'image/png', null, true),
        ], ['HTTP_AUTHORIZATION' => 'Bearer '.$tokens['access_token']]);
        self::assertResponseIsSuccessful();
        @unlink($pngTmp);

        $client->request('GET', '/api/v1/auth/me/avatar', [], [], [
            'HTTP_AUTHORIZATION' => 'Bearer '.$tokens['access_token'],
        ]);
        self::assertResponseIsSuccessful();
        self::assertSame('image/png', $client->getResponse()->headers->get('Content-Type'));

        // 4. Access /roles and /admin/users without permissions -> 403 Forbidden
        $client->request('GET', '/api/v1/roles', [], [], [
            'HTTP_AUTHORIZATION' => 'Bearer '.$tokens['access_token'],
        ]);
        self::assertResponseStatusCodeSame(Response::HTTP_FORBIDDEN);

        $client->request('GET', '/api/v1/admin/users', [], [], [
            'HTTP_AUTHORIZATION' => 'Bearer '.$tokens['access_token'],
        ]);
        self::assertResponseStatusCodeSame(Response::HTTP_FORBIDDEN);

        // 5. Refresh token rotation
        $oldRefreshToken = $tokens['refresh_token'];
        $client->request('POST', '/api/v1/auth/refresh', [], [], ['CONTENT_TYPE' => 'application/json'], json_encode([
            'refreshToken' => $oldRefreshToken,
        ], JSON_THROW_ON_ERROR));
        self::assertResponseIsSuccessful();

        // 6. Reuse old refresh token -> 401 & immediate session revocation
        $client->request('POST', '/api/v1/auth/refresh', [], [], ['CONTENT_TYPE' => 'application/json'], json_encode([
            'refreshToken' => $oldRefreshToken,
        ], JSON_THROW_ON_ERROR));
        self::assertResponseStatusCodeSame(Response::HTTP_UNAUTHORIZED);

        // 7. Old access token must now be rejected because session was revoked in Redis
        $client->request('GET', '/api/v1/auth/me', [], [], [
            'HTTP_AUTHORIZATION' => 'Bearer '.$tokens['access_token'],
        ]);
        self::assertResponseStatusCodeSame(Response::HTTP_UNAUTHORIZED);

        // 8. Password reset request always returns 202 (prevents user enumeration)
        $client->request('POST', '/api/v1/auth/password-reset/request', [], [], ['CONTENT_TYPE' => 'application/json'], json_encode([
            'email' => 'nonexistent@garudabase.dev',
        ], JSON_THROW_ON_ERROR));
        self::assertResponseStatusCodeSame(Response::HTTP_ACCEPTED);

        // 9. Invalid email verification token returns 400 with localized error_code
        $client->request('POST', '/api/v1/auth/verify-email', [], [], [
            'CONTENT_TYPE' => 'application/json',
            'HTTP_ACCEPT_LANGUAGE' => 'id',
        ], json_encode(['token' => 'invalid-token'], JSON_THROW_ON_ERROR));
        self::assertResponseStatusCodeSame(Response::HTTP_BAD_REQUEST);
    }
}
