<?php

declare(strict_types=1);

namespace App\Module\AccessControl\Controller;

use App\Module\AccessControl\Entity\Permission;
use App\Module\AccessControl\Entity\Role;
use App\Module\AuditLog\Service\AuditLogger;
use Doctrine\ORM\EntityManagerInterface;
use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Exception\BadRequestHttpException;
use Symfony\Component\HttpKernel\Exception\ConflictHttpException;
use Symfony\Component\Routing\Attribute\Route;
use Symfony\Component\Security\Http\Attribute\IsGranted;

#[Route('/api/v1/roles')]
final class RoleController extends AbstractController
{
    public function __construct(
        private readonly EntityManagerInterface $entityManager,
        private readonly AuditLogger $auditLogger,
    ) {
    }

    #[Route('', name: 'roles_list', methods: ['GET'])]
    #[IsGranted('roles:read')]
    public function list(): JsonResponse
    {
        /** @var list<Role> $roles */
        $roles = $this->entityManager->getRepository(Role::class)->findAll();

        $data = array_map(static fn (Role $role): array => [
            'id' => $role->getId()->toRfc4122(),
            'name' => $role->getName(),
            'description' => $role->getDescription(),
            'is_system' => $role->isSystem(),
            'permissions' => array_map(
                static fn (Permission $p): string => $p->getCode(),
                $role->getPermissions()->toArray(),
            ),
        ], $roles);

        return $this->json(['roles' => $data]);
    }

    #[Route('', name: 'roles_create', methods: ['POST'])]
    #[IsGranted('roles:write')]
    public function create(Request $request): JsonResponse
    {
        /** @var array<string, mixed> $payload */
        $payload = json_decode($request->getContent(), true) ?: [];
        $name = \is_string($payload['name'] ?? null) ? strtoupper(trim($payload['name'])) : '';
        $description = \is_string($payload['description'] ?? null) ? trim($payload['description']) : '';

        if ('' === $name || 1 !== preg_match('/^ROLE_[A-Z0-9_]+$/', $name)) {
            throw new BadRequestHttpException('Role name must match ROLE_[A-Z0-9_]+.');
        }

        if (null !== $this->entityManager->getRepository(Role::class)->findOneBy(['name' => $name])) {
            throw new ConflictHttpException('Role already exists.');
        }

        $role = new Role($name, $description);
        $this->entityManager->persist($role);
        $this->entityManager->flush();

        $this->auditLogger->logAudit('role.created', 'role', $role->getId()->toRfc4122(), 'success', [
            'name' => $role->getName(),
        ]);

        return $this->json([
            'id' => $role->getId()->toRfc4122(),
            'name' => $role->getName(),
            'description' => $role->getDescription(),
        ], Response::HTTP_CREATED);
    }
}
