<?php

declare(strict_types=1);

namespace App\Core\Http;

use Symfony\Component\DependencyInjection\Attribute\Autowire;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Event\ExceptionEvent;
use Symfony\Component\HttpKernel\Exception\HttpExceptionInterface;
use Symfony\Component\HttpKernel\KernelEvents;
use Symfony\Component\Validator\Exception\ValidationFailedException;

final readonly class ProblemDetailsExceptionListener implements EventSubscriberInterface
{
    public function __construct(
        private RequestIdContext $requestContext,
        #[Autowire(param: 'kernel.debug')]
        private bool $debug,
    ) {
    }

    public static function getSubscribedEvents(): array
    {
        return [
            KernelEvents::EXCEPTION => ['onKernelException', 0],
        ];
    }

    public function onKernelException(ExceptionEvent $event): void
    {
        $exception = $event->getThrowable();
        $request = $event->getRequest();

        $status = Response::HTTP_INTERNAL_SERVER_ERROR;
        $headers = [];
        $errors = [];

        if ($exception instanceof HttpExceptionInterface) {
            $status = $exception->getStatusCode();
            $headers = $exception->getHeaders();
        }

        $previous = $exception->getPrevious();
        if ($previous instanceof ValidationFailedException) {
            $status = Response::HTTP_UNPROCESSABLE_ENTITY;
            foreach ($previous->getViolations() as $violation) {
                $errors[] = [
                    'field' => $violation->getPropertyPath(),
                    'code' => (string) ($violation->getCode() ?? 'validation_error'),
                    'message' => (string) $violation->getMessage(),
                ];
            }
        }

        $title = Response::$statusTexts[$status] ?? 'Error';
        $detail = ($status >= 500 && !$this->debug)
            ? 'An unexpected internal error occurred.'
            : $exception->getMessage();

        $payload = [
            'type' => sprintf('https://garudabase.dev/errors/%d', $status),
            'title' => $title,
            'status' => $status,
            'detail' => $detail,
            'instance' => $request->getPathInfo(),
            'trace_id' => $this->requestContext->getTraceId(),
            'errors' => $errors,
        ];

        $response = new JsonResponse($payload, $status, $headers);
        $response->headers->set('Content-Type', 'application/problem+json');

        $event->setResponse($response);
    }
}
