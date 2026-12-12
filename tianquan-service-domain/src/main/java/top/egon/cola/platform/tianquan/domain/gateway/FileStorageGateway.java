package top.egon.cola.platform.tianquan.domain.gateway;

import top.egon.cola.platform.tianquan.facade.ActorContext;

import java.util.Map;

public interface FileStorageGateway {

    record StoredObject(byte[] bytes, String contentType, String fileName) {}

    Map<String, Object> upload(ActorContext actor, String category, String fileName, String contentType, byte[] bytes);

    StoredObject download(ActorContext actor, String objectKey);
}
