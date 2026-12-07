package top.egon.cola.platform.tianquan.shoubing.admin.config.observability;

import io.grpc.ForwardingServerCall;
import io.grpc.ForwardingServerCallListener;
import io.grpc.Metadata;
import io.grpc.ServerCall;
import io.grpc.ServerCallHandler;
import io.grpc.ServerInterceptor;
import io.grpc.Status;
import io.opentelemetry.api.OpenTelemetry;
import io.opentelemetry.api.trace.Span;
import io.opentelemetry.api.trace.SpanKind;
import io.opentelemetry.api.trace.StatusCode;
import io.opentelemetry.api.trace.propagation.W3CTraceContextPropagator;
import io.opentelemetry.context.Context;
import io.opentelemetry.context.Scope;
import io.opentelemetry.context.propagation.TextMapGetter;
import java.util.concurrent.atomic.AtomicBoolean;

/** Runs after native metadata validation; exports only RPC method and status, never its payload or credentials. */
final class IdentityDirectoryRpcTracingInterceptor implements ServerInterceptor {
    private static final TextMapGetter<Metadata> GETTER = new TextMapGetter<>() {
        @Override
        public Iterable<String> keys(Metadata carrier) { return carrier.keys(); }
        @Override
        public String get(Metadata carrier, String key) {
            return carrier == null ? null : carrier.get(Metadata.Key.of(key, Metadata.ASCII_STRING_MARSHALLER));
        }
    };
    private final OpenTelemetry telemetry;

    IdentityDirectoryRpcTracingInterceptor(OpenTelemetry telemetry) { this.telemetry = telemetry; }

    @Override
    public <ReqT, RespT> ServerCall.Listener<ReqT> interceptCall(
            ServerCall<ReqT, RespT> call, Metadata headers, ServerCallHandler<ReqT, RespT> next) {
        var method = call.getMethodDescriptor();
        Context parent = W3CTraceContextPropagator.getInstance().extract(Context.root(), headers, GETTER);
        Span span = telemetry.getTracer("stellar.native-rpc").spanBuilder(method.getFullMethodName())
                .setParent(parent).setSpanKind(SpanKind.SERVER).setAttribute("rpc.system", "grpc")
                .setAttribute("rpc.service", method.getServiceName())
                .setAttribute("rpc.method", method.getBareMethodName()).startSpan();
        Context context = parent.with(span);
        AtomicBoolean ended = new AtomicBoolean();
        ServerCall<ReqT, RespT> observed = new ForwardingServerCall.SimpleForwardingServerCall<>(call) {
            @Override
            public void close(Status status, Metadata trailers) {
                try { super.close(status, trailers); }
                finally { finish(status); }
            }
            private void finish(Status status) {
                if (ended.compareAndSet(false, true)) {
                    span.setAttribute("rpc.grpc.status_code", status.getCode().value());
                    if (!status.isOk()) { span.setStatus(StatusCode.ERROR, status.getCode().name()); }
                    span.end();
                }
            }
        };
        try (Scope ignored = context.makeCurrent()) {
            ServerCall.Listener<ReqT> listener = next.startCall(observed, headers);
            return new ForwardingServerCallListener.SimpleForwardingServerCallListener<>(listener) {
                @Override
                public void onMessage(ReqT message) {
                    try (Scope ignored = context.makeCurrent()) { super.onMessage(message); }
                }
                @Override
                public void onHalfClose() {
                    try (Scope ignored = context.makeCurrent()) { super.onHalfClose(); }
                }
                @Override
                public void onReady() {
                    try (Scope ignored = context.makeCurrent()) { super.onReady(); }
                }
                @Override
                public void onComplete() {
                    try (Scope ignored = context.makeCurrent()) { super.onComplete(); }
                    finally { finish(Status.OK); }
                }
                @Override
                public void onCancel() {
                    try (Scope ignored = context.makeCurrent()) { super.onCancel(); }
                    finally { finish(Status.CANCELLED); }
                }
                private void finish(Status status) {
                    if (ended.compareAndSet(false, true)) {
                        span.setAttribute("rpc.grpc.status_code", status.getCode().value());
                        if (!status.isOk()) { span.setStatus(StatusCode.ERROR, status.getCode().name()); }
                        span.end();
                    }
                }
            };
        } catch (RuntimeException | Error failure) {
            if (ended.compareAndSet(false, true)) {
                span.setStatus(StatusCode.ERROR, failure.getClass().getSimpleName());
                span.end();
            }
            throw failure;
        }
    }
}
