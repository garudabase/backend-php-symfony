<?php

declare(strict_types=1);

namespace App\Module\AuditLog\Controller;

use App\Module\AuditLog\Entity\AuditLog;
use Doctrine\ORM\EntityManagerInterface;
use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\Routing\Attribute\Route;
use Symfony\Component\Security\Http\Attribute\IsGranted;

#[Route('/api/v1/audit-logs')]
final class AuditLogController extends AbstractController
{
    public function __construct(
        private readonly EntityManagerInterface $entityManager,
    ) {
    }

    #[Route('', name: 'audit_logs_list', methods: ['GET'])]
    #[IsGranted('audit:read')]
    public function list(): JsonResponse
    {
        /** @var list<AuditLog> $logs */
        $logs = $this->entityManager->getRepository(AuditLog::class)->findBy([], ['createdAt' => 'DESC'], 50);

        $data = array_map(static fn (AuditLog $log): array => [
            'id' => $log->getId()->toRfc4122(),
            'trace_id' => $log->getTraceId(),
            'actor_id' => $log->getActorId(),
            'event' => $log->getEvent(),
            'target_type' => $log->getTargetType(),
            'target_id' => $log->getTargetId(),
            'outcome' => $log->getOutcome(),
            'created_at' => $log->getCreatedAt()->format(\DateTimeInterface::ATOM),
        ], $logs);

        return $this->json(['audit_logs' => $data]);
    }
}
