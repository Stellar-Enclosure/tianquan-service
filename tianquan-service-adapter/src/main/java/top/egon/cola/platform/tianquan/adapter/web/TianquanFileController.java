package top.egon.cola.platform.tianquan.adapter.web;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import org.springframework.http.ContentDisposition;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;
import top.egon.cola.component.yuheng.openapi.annotation.EgonApiCatalog;
import top.egon.cola.component.yuheng.openapi.annotation.EgonGatewayPolicy;
import top.egon.cola.platform.tianquan.application.FileStorageApplicationService;
import top.egon.cola.platform.tianquan.common.TianquanApiResponse;
import top.egon.cola.platform.tianquan.common.TianquanBizException;
import top.egon.cola.platform.tianquan.domain.gateway.FileStorageGateway;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Map;

@RestController
@RequestMapping("/api/v1/tianquan/files")
@Tag(name = "tianquan")
@EgonApiCatalog(
        businessDomainCode = "xingyuan",
        businessDomainName = "平台治理域",
        entityDomainCode = "tianquan",
        entityDomainName = "天权统一身份与权限实体域",
        interfaceGroupCode = "tianquan")
public class TianquanFileController {

    private final FileStorageApplicationService fileService;
    private final ActorContextResolver actorResolver;

    public TianquanFileController(FileStorageApplicationService fileService, ActorContextResolver actorResolver) {
        this.fileService = fileService;
        this.actorResolver = actorResolver;
    }

    @Operation(operationId = "tianquan.file.upload", summary = "Upload file attachment to S3 object storage")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @PostMapping(value = "/upload", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    public TianquanApiResponse<Map<String, Object>> upload(
            @RequestParam("file") MultipartFile file,
            @RequestParam(value = "category", defaultValue = "attachments") String category) {
        try {
            return TianquanApiResponse.ok(fileService.upload(
                    actorResolver.requireActor(),
                    category,
                    file.getOriginalFilename(),
                    file.getContentType(),
                    file.getBytes()
            ));
        } catch (IOException e) {
            throw TianquanBizException.badRequest("读取上传文件失败: " + e.getMessage());
        }
    }

    @Operation(operationId = "tianquan.file.download", summary = "Download file attachment from S3 object storage")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @GetMapping("/download")
    public ResponseEntity<byte[]> download(@RequestParam("key") String key) {
        FileStorageGateway.StoredObject obj = fileService.download(actorResolver.requireActor(), key);
        MediaType mediaType;
        try {
            mediaType = MediaType.parseMediaType(obj.contentType());
        } catch (Exception ignored) {
            mediaType = MediaType.APPLICATION_OCTET_STREAM;
        }
        ContentDisposition disposition = ContentDisposition.inline()
                .filename(obj.fileName(), StandardCharsets.UTF_8)
                .build();
        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION, disposition.toString())
                .contentType(mediaType)
                .body(obj.bytes());
    }
}
