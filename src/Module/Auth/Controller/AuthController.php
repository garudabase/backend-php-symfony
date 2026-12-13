<?php

declare(strict_types=1);

namespace App\Module\Auth\Controller;

use App\Core\Http\RequestIdContext;
use App\Module\Auth\DTO\LoginRequest;
use App\Module\Auth\DTO\RefreshTokenRequest;
use App\Module\Auth\DTO\RegisterRequest;
use App\Module\Auth\Entity\User;
use App\Module\Auth\Service\AuthService;
use App\Module\Auth\Service\MfaService;
use Doctrine\ORM\EntityManagerInterface;
use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Attribute\MapRequestPayload;
use Symfony\Component\HttpKernel\Exception\BadRequestHttpException;
use Symfony\Component\Routing\Attribute\Route;
use Symfony\Component\Security\Http\Attribute\CurrentUser;

#[Route('/api/v1/auth')]
final class AuthController extends AbstractController
{
    public function __construct(
        private readonly AuthService $authService,
        private readonly MfaService $mfaService,
        private readonly EntityManagerInterface $entityManager,
        private readonly RequestIdContext $requestContext,
    ) {
    }

    #[Route('/register', name: 'auth_register', methods: ['POST'])]
    public function register(#[MapRequestPayload] RegisterRequest $dto): JsonResponse
    {
        $user = $this->authService->register($dto->email, $dto->password);

        return $this->json([
            'id' => $user->getId()->toRfc4122(),
            'email' => $user->getEmail(),
            'status' => $user->getStatus(),
        ], Response::HTTP_CREATED);
    }

    #[Route('/login', name: 'auth_login', methods: ['POST'])]
    public function login(#[MapRequestPayload] LoginRequest $dto, Request $request): JsonResponse
    {
        $tokens = $this->authService->login(
            $dto->email,
            $dto->password,
            $dto->mfaCode,
            $request->getClientIp(),
            $request->headers->get('User-Agent'),
        );

        return $this->json($tokens);
    }

    #[Route('/refresh', name: 'auth_refresh', methods: ['POST'])]
    public function refresh(#[MapRequestPayload] RefreshTokenRequest $dto): JsonResponse
    {
        return $this->json($this->authService->refresh($dto->refreshToken));
    }

    #[Route('/logout', name: 'auth_logout', methods: ['POST'])]
    public function logout(): JsonResponse
    {
        $sid = $this->requestContext->getSessionId();
        if (null !== $sid) {
            $this->authService->logout($sid);
        }

        return $this->json(null, Response::HTTP_NO_CONTENT);
    }

    #[Route('/me', name: 'auth_me', methods: ['GET'])]
    public function me(#[CurrentUser] User $user): JsonResponse
    {
        return $this->json([
            'id' => $user->getId()->toRfc4122(),
            'email' => $user->getEmail(),
            'status' => $user->getStatus(),
            'mfa_enabled' => $user->isMfaEnabled(),
            'roles' => $user->getRoles(),
            'permissions' => $user->getPermissionCodes(),
        ]);
    }

    #[Route('/mfa/setup', name: 'auth_mfa_setup', methods: ['POST'])]
    public function mfaSetup(#[CurrentUser] User $user): JsonResponse
    {
        $secret = $this->mfaService->generateSecret();
        $user->enableMfa($secret);
        $this->entityManager->flush();
        $email = $user->getEmail();

        return $this->json([
            'secret' => $secret,
            'provisioning_uri' => '' !== $email
                ? $this->mfaService->getProvisioningUri($secret, $email)
                : '',
        ]);
    }

    #[Route('/mfa/verify', name: 'auth_mfa_verify', methods: ['POST'])]
    public function mfaVerify(#[CurrentUser] User $user, Request $request): JsonResponse
    {
        /** @var array<string, mixed> $data */
        $data = json_decode($request->getContent(), true) ?: [];
        $code = \is_string($data['code'] ?? null) ? $data['code'] : '';
        $secret = $user->getMfaSecret();

        if (null === $secret || !$this->mfaService->verifyCode($secret, $code)) {
            throw new BadRequestHttpException('Invalid MFA verification code.');
        }

        return $this->json(['verified' => true]);
    }
}
