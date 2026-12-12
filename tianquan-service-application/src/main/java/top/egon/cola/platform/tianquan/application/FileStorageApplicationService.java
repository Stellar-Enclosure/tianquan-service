package top.egon.cola.platform.tianquan.application;

import org.springframework.stereotype.Service;
import top.egon.cola.platform.tianquan.domain.gateway.FileStorageGateway;
import top.egon.cola.platform.tianquan.facade.ActorContext;

import java.util.Map;

@Service
public class FileStorageApplicationService {

    private final FileStorageGateway fileStorageGateway;

    public FileStorageApplicationService(FileStorageGateway fileStorageGateway) {
        this.fileStorageGateway = fileStorageGateway;
    }

    public Map<String, Object> upload(ActorContext actor, String category, String fileName, String contentType, byte[] bytes) {
        return fileStorageGateway.upload(actor, category, fileName, contentType, bytes);
    }

    public FileStorageGateway.StoredObject download(ActorContext actor, String objectKey) {
        return fileStorageGateway.download(actor, objectKey);
    }
}
