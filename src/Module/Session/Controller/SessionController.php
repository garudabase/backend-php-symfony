<?php

declare(strict_types=1);

namespace App\Module\Session\Controller;

use App\Module\AccessControl\Security\PermissionVoter;
use App\Module\Auth\Entity\User;
use App\Module\Session\Entity\UserSession;
use App\Module\Session\Service\SessionManager;
use Doctrine\ORM\EntityManagerInterface;
use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Exception\NotFoundHttpException;
use Symfony\Component\Routing\Attribute\Route;
use Symfony\Component\Security\Http\Attribute\CurrentUser;

#[Route('/api/v1/sessions')]
final class SessionController extends AbstractController
{
    public function __construct(
        private readonly EntityManagerInterface $entityManager,
        private readonly SessionManager $sessionManager,
    ) {
    }

    #[Route('', name: 'sessions_list', methods: ['GET'])]
    public function list(#[CurrentUser] User $user): JsonResponse
    {
        /** @var list<UserSession> $sessions */
        $sessions = $this->entityManager->getRepository(UserSession::class)->findBy(
            ['user' => $user, 'revokedAt' => null],
            ['lastSeenAt' => 'DESC'],
        );

        $data = array_map(static fn (UserSession $s): array => [
            'id' => $s->getId()->toRfc4122(),
            'ip_address' => $s->getIpAddress(),
            'user_agent' => $s->getUserAgent(),
            'last_seen_at' => $s->getLastSeenAt()->format(\DateTimeInterface::ATOM),
            'expires_at' => $s->getExpiresAt()->format(\DateTimeInterface::ATOM),
        ], $sessions);

        return $this->json(['sessions' => $data]);
    }

    #[Route('/{id}', name: 'sessions_revoke', methods: ['DELETE'])]
    public function revoke(string $id): JsonResponse
    {
        $session = $this->entityManager->getRepository(UserSession::class)->find($id);
        if (!$session instanceof UserSession) {
            throw new NotFoundHttpException('Session not found.');
        }

        $this->denyAccessUnlessGranted(PermissionVoter::SESSION_REVOKE, $session);
        $this->sessionManager->revokeSession($session);

        return $this->json(null, Response::HTTP_NO_CONTENT);
    }

    #[Route('', name: 'sessions_revoke_all', methods: ['DELETE'])]
    public function revokeAll(#[CurrentUser] User $user): JsonResponse
    {
        $count = $this->sessionManager->revokeAllUserSessions($user);

        return $this->json(['revoked_count' => $count]);
    }
}
