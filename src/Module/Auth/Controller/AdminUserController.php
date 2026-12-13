<?php

declare(strict_types=1);

namespace App\Module\Auth\Controller;

use App\Module\Auth\Entity\User;
use App\Module\Auth\Service\AuthService;
use Doctrine\ORM\EntityManagerInterface;
use OpenApi\Attributes as OA;
use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Exception\NotFoundHttpException;
use Symfony\Component\Routing\Attribute\Route;
use Symfony\Component\Security\Http\Attribute\IsGranted;

#[OA\Tag(name: 'Admin Users')]
#[Route('/api/v1/admin/users')]
final class AdminUserController extends AbstractController
{
    public function __construct(
        private readonly EntityManagerInterface $entityManager,
        private readonly AuthService $authService,
    ) {
    }

    #[OA\Get(
        summary: 'List users (requires users:read)',
        parameters: [
            new OA\Parameter(name: 'page', in: 'query', schema: new OA\Schema(type: 'integer', default: 1, minimum: 1)),
            new OA\Parameter(name: 'per_page', in: 'query', schema: new OA\Schema(type: 'integer', default: 25, maximum: 100, minimum: 1)),
        ],
        responses: [
            new OA\Response(response: 200, description: 'Paginated users list'),
            new OA\Response(response: 403, description: 'Forbidden (missing users:read)'),
        ],
    )]
    #[Route('', name: 'admin_users_list', methods: ['GET'])]
    #[IsGranted('users:read')]
    public function list(Request $request): JsonResponse
    {
        $page = max(1, $request->query->getInt('page', 1));
        $perPage = min(100, max(1, $request->query->getInt('per_page', 25)));
        $offset = ($page - 1) * $perPage;

        $repo = $this->entityManager->getRepository(User::class);
        $total = $repo->count([]);

        /** @var list<User> $users */
        $users = $repo->findBy([], ['createdAt' => 'DESC'], $perPage, $offset);

        $data = array_map(static fn (User $u): array => [
            'id' => $u->getId()->toRfc4122(),
            'email' => $u->getEmail(),
            'full_name' => $u->getFullName(),
            'status' => $u->getStatus(),
            'mfa_enabled' => $u->isMfaEnabled(),
            'email_verified' => $u->isEmailVerified(),
            'roles' => $u->getRoles(),
            'created_at' => $u->getCreatedAt()->format(\DateTimeInterface::ATOM),
        ], $users);

        return $this->json([
            'users' => $data,
            'meta' => [
                'page' => $page,
                'per_page' => $perPage,
                'total' => $total,
                'total_pages' => max(1, (int) ceil($total / $perPage)),
            ],
        ]);
    }

    #[OA\Post(
        summary: 'Disable MFA and revoke all sessions for a user (requires users:write)',
        responses: [
            new OA\Response(response: 204, description: 'MFA disabled and sessions revoked'),
            new OA\Response(response: 403, description: 'Forbidden (missing users:write)'),
            new OA\Response(response: 404, description: 'User not found'),
        ],
    )]
    #[Route('/{id}/reset-mfa', name: 'admin_users_reset_mfa', methods: ['POST'])]
    #[IsGranted('users:write')]
    public function resetMfa(string $id): JsonResponse
    {
        $user = $this->findUserOrFail($id);
        $this->authService->adminResetMfa($user);

        return $this->json(null, Response::HTTP_NO_CONTENT);
    }

    #[OA\Post(
        summary: 'Randomize password, revoke all sessions, and email reset token (requires users:write)',
        responses: [
            new OA\Response(response: 204, description: 'Password randomized and reset email sent'),
            new OA\Response(response: 403, description: 'Forbidden (missing users:write)'),
            new OA\Response(response: 404, description: 'User not found'),
        ],
    )]
    #[Route('/{id}/force-password-reset', name: 'admin_users_force_password_reset', methods: ['POST'])]
    #[IsGranted('users:write')]
    public function forcePasswordReset(string $id): JsonResponse
    {
        $user = $this->findUserOrFail($id);
        $this->authService->adminForcePasswordReset($user);

        return $this->json(null, Response::HTTP_NO_CONTENT);
    }

    private function findUserOrFail(string $id): User
    {
        $user = $this->entityManager->getRepository(User::class)->find($id);
        if (!$user instanceof User) {
            throw new NotFoundHttpException('auth.user_not_found');
        }

        return $user;
    }
}
