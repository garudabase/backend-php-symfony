<?php

declare(strict_types=1);

namespace App\Module\Auth\Service;

use App\Core\Http\RequestIdContext;
use App\Module\AuditLog\Service\AuditLogger;
use App\Module\Auth\Entity\User;
use App\Module\Session\Entity\UserSession;
use App\Module\Session\Service\SessionManager;
use Doctrine\ORM\EntityManagerInterface;
use Lexik\Bundle\JWTAuthenticationBundle\Services\JWTTokenManagerInterface;
use Symfony\Component\HttpKernel\Exception\ConflictHttpException;
use Symfony\Component\HttpKernel\Exception\LockedHttpException;
use Symfony\Component\HttpKernel\Exception\UnauthorizedHttpException;
use Symfony\Component\PasswordHasher\Hasher\UserPasswordHasherInterface;

final readonly class AuthService
{
    private const int MAX_FAILED_ATTEMPTS = 5;
    private const int LOCK_MINUTES = 15;

    public function __construct(
        private EntityManagerInterface $entityManager,
        private UserPasswordHasherInterface $passwordHasher,
        private JWTTokenManagerInterface $jwtManager,
        private SessionManager $sessionManager,
        private MfaService $mfaService,
        private AuditLogger $auditLogger,
        private RequestIdContext $requestContext,
    ) {
    }

    public function register(string $email, string $password): User
    {
        $normalizedEmail = strtolower(trim($email));
        $existing = $this->entityManager->getRepository(User::class)->findOneBy(['email' => $normalizedEmail]);
        if (null !== $existing) {
            throw new ConflictHttpException('An account with this email already exists.');
        }

        $user = new User($normalizedEmail);
        $user->setPasswordHash($this->passwordHasher->hashPassword($user, $password));

        $this->entityManager->persist($user);
        $this->entityManager->flush();

        $this->auditLogger->logAudit('auth.user.registered', 'user', $user->getId()->toRfc4122());

        return $user;
    }

    /**
     * @return array{access_token: string, refresh_token: string, token_type: string, session_id: string}
     */
    public function login(
        string $email,
        string $password,
        ?string $mfaCode,
        ?string $ipAddress,
        ?string $userAgent,
    ): array {
        $normalizedEmail = strtolower(trim($email));
        /** @var User|null $user */
        $user = $this->entityManager->getRepository(User::class)->findOneBy(['email' => $normalizedEmail]);

        if (null === $user) {
            $this->auditLogger->logSecurity('auth.login.failure', 'invalid_credentials', ['email' => $normalizedEmail]);

            throw new UnauthorizedHttpException('Bearer', 'Invalid credentials.');
        }

        if ($user->isCurrentlyLocked()) {
            $this->auditLogger->logSecurity('auth.login.failure', 'account_locked', [
                'user_id' => $user->getId()->toRfc4122(),
            ]);

            throw new LockedHttpException('Account is temporarily locked due to too many failed attempts.');
        }

        if (!$this->passwordHasher->isPasswordValid($user, $password)) {
            $user->incrementFailedLoginAttempts();
            if ($user->getFailedLoginAttempts() >= self::MAX_FAILED_ATTEMPTS) {
                $user->lockUntil((new \DateTimeImmutable())->modify(sprintf('+%d minutes', self::LOCK_MINUTES)));
                $this->auditLogger->logSecurity('auth.account.locked', 'locked', [
                    'user_id' => $user->getId()->toRfc4122(),
                ]);
            }
            $this->entityManager->flush();

            $this->auditLogger->logSecurity('auth.login.failure', 'invalid_credentials', [
                'user_id' => $user->getId()->toRfc4122(),
            ]);

            throw new UnauthorizedHttpException('Bearer', 'Invalid credentials.');
        }

        if ($user->isMfaEnabled()) {
            $secret = $user->getMfaSecret();
            if (null === $mfaCode || null === $secret || !$this->mfaService->verifyCode($secret, $mfaCode)) {
                $this->auditLogger->logSecurity('auth.login.failure', 'mfa_required', [
                    'user_id' => $user->getId()->toRfc4122(),
                ]);

                throw new UnauthorizedHttpException('Bearer', 'Valid MFA code is required.');
            }
        }

        $user->resetFailedLoginAttempts();
        $this->entityManager->flush();

        $sessionResult = $this->sessionManager->createSession($user, $ipAddress, $userAgent);
        $session = $sessionResult['session'];
        $sid = $session->getId()->toRfc4122();

        $this->requestContext->setActorId($user->getId()->toRfc4122());
        $this->requestContext->setSessionId($sid);

        $accessToken = $this->issueAccessToken($user, $session);

        $this->auditLogger->logSecurity('auth.login.success', 'success', [
            'user_id' => $user->getId()->toRfc4122(),
            'session_id' => $sid,
        ], 'info');

        return [
            'access_token' => $accessToken,
            'refresh_token' => $sessionResult['refresh_token'],
            'token_type' => 'Bearer',
            'session_id' => $sid,
        ];
    }

    /**
     * @return array{access_token: string, refresh_token: string, token_type: string, session_id: string}
     */
    public function refresh(string $refreshToken): array
    {
        $rotated = $this->sessionManager->rotateRefreshToken($refreshToken);
        $session = $rotated['session'];
        $user = $session->getUser();
        $sid = $session->getId()->toRfc4122();

        return [
            'access_token' => $this->issueAccessToken($user, $session),
            'refresh_token' => $rotated['refresh_token'],
            'token_type' => 'Bearer',
            'session_id' => $sid,
        ];
    }

    public function logout(string $sessionId): void
    {
        $session = $this->entityManager->getRepository(UserSession::class)->find($sessionId);
        if ($session instanceof UserSession) {
            $this->sessionManager->revokeSession($session);
        }
    }

    private function issueAccessToken(User $user, UserSession $session): string
    {
        return $this->jwtManager->createFromPayload($user, [
            'sid' => $session->getId()->toRfc4122(),
        ]);
    }
}
