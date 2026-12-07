package top.egon.cola.platform.tianquan.jianshen.admin.config.observability;

import io.grpc.CallOptions;
import io.grpc.Channel;
import io.grpc.ClientCall;
import io.grpc.ClientInterceptor;
import io.grpc.ForwardingClientCall;
import io.grpc.ForwardingClientCallListener;
import io.grpc.Metadata;
import io.grpc.MethodDescriptor;
import io.grpc.Status;
import io.opentelemetry.api.OpenTelemetry;
import io.opentelemetry.api.trace.Span;
import io.opentelemetry.api.trace.SpanKind;
import io.opentelemetry.api.trace.StatusCode;
import io.opentelemetry.api.trace.propagation.W3CTraceContextPropagator;
import io.opentelemetry.context.Context;
import io.opentelemetry.context.Scope;
import java.util.concurrent.atomic.AtomicBoolean;

/** Observes a physical native RPC call without changing its admission, deadline or retry semantics. */
final class IdentityDirectoryRpcTracingInterceptor implements ClientInterceptor {
    private final OpenTelemetry telemetry;

    IdentityDirectoryRpcTracingInterceptor(OpenTelemetry telemetry) {
        this.telemetry = telemetry;
    }

    @Override
    public <ReqT, RespT> ClientCall<ReqT, RespT> interceptCall(
            MethodDescriptor<ReqT, RespT> method, CallOptions options, Channel next) {
        Context parent = Context.current();
        ClientCall<ReqT, RespT> delegate = next.newCall(method, options);
        return new ForwardingClientCall.SimpleForwardingClientCall<>(delegate) {
            @Override
            public void start(Listener<RespT> listener, Metadata headers) {
                Span span = telemetry.getTracer("stellar.native-rpc")
                        .spanBuilder(method.getFullMethodName()).setParent(parent).setSpanKind(SpanKind.CLIENT)
                        .setAttribute("rpc.system", "grpc")
                        .setAttribute("rpc.service", method.getServiceName())
                        .setAttribute("rpc.method", method.getBareMethodName()).startSpan();
                Context context = parent.with(span);
                AtomicBoolean ended = new AtomicBoolean();
                try (Scope ignored = context.makeCurrent()) {
                    // Only tracing headers change. The following native interceptor validates all
                    // framework identity/auth headers and preserves a valid W3C parent.
                    W3CTraceContextPropagator.getInstance().inject(context, headers,
                            (carrier, key, value) -> {
                                Metadata.Key<String> field = Metadata.Key.of(key, Metadata.ASCII_STRING_MARSHALLER);
                                carrier.discardAll(field);
                                carrier.put(field, value);
                            });
                    super.start(new ForwardingClientCallListener.SimpleForwardingClientCallListener<>(listener) {
                        @Override
                        public void onHeaders(Metadata metadata) {
                            try (Scope ignored = context.makeCurrent()) { super.onHeaders(metadata); }
                        }
                        @Override
                        public void onMessage(RespT message) {
                            try (Scope ignored = context.makeCurrent()) { super.onMessage(message); }
                        }
                        @Override
                        public void onReady() {
                            try (Scope ignored = context.makeCurrent()) { super.onReady(); }
                        }
                        @Override
                        public void onClose(Status status, Metadata trailers) {
                            try (Scope ignored = context.makeCurrent()) { super.onClose(status, trailers); }
                            finally {
                                if (ended.compareAndSet(false, true)) {
                                    span.setAttribute("rpc.grpc.status_code", status.getCode().value());
                                    if (!status.isOk()) { span.setStatus(StatusCode.ERROR, status.getCode().name()); }
                                    span.end();
                                }
                            }
                        }
                    }, headers);
                } catch (RuntimeException | Error failure) {
                    if (ended.compareAndSet(false, true)) {
                        span.setStatus(StatusCode.ERROR, failure.getClass().getSimpleName());
                        span.end();
                    }
                    throw failure;
                }
            }
        };
    }
}
