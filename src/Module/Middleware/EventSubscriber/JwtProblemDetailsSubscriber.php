<?php

declare(strict_types=1);

namespace App\Module\Middleware\EventSubscriber;

use App\Core\Http\RequestIdContext;
use Lexik\Bundle\JWTAuthenticationBundle\Event\JWTExpiredEvent;
use Lexik\Bundle\JWTAuthenticationBundle\Event\JWTInvalidEvent;
use Lexik\Bundle\JWTAuthenticationBundle\Event\JWTNotFoundEvent;
use Lexik\Bundle\JWTAuthenticationBundle\Events;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Response;

final readonly class JwtProblemDetailsSubscriber implements EventSubscriberInterface
{
    public function __construct(
        private RequestIdContext $requestContext,
    ) {
    }

    public static function getSubscribedEvents(): array
    {
        return [
            Events::JWT_NOT_FOUND => 'onJwtNotFound',
            Events::JWT_INVALID => 'onJwtInvalid',
            Events::JWT_EXPIRED => 'onJwtExpired',
        ];
    }

    public function onJwtNotFound(JWTNotFoundEvent $event): void
    {
        $event->setResponse($this->buildProblemResponse('Authentication token is required.'));
    }

    public function onJwtInvalid(JWTInvalidEvent $event): void
    {
        $event->setResponse($this->buildProblemResponse('Invalid authentication token.'));
    }

    public function onJwtExpired(JWTExpiredEvent $event): void
    {
        $event->setResponse($this->buildProblemResponse('Authentication token has expired.'));
    }

    private function buildProblemResponse(string $detail): JsonResponse
    {
        $response = new JsonResponse([
            'type' => 'https://garudabase.dev/errors/401',
            'title' => 'Unauthorized',
            'status' => Response::HTTP_UNAUTHORIZED,
            'detail' => $detail,
            'trace_id' => $this->requestContext->getTraceId(),
            'errors' => [],
        ], Response::HTTP_UNAUTHORIZED);

        $response->headers->set('Content-Type', 'application/problem+json');

        return $response;
    }
}
