package top.egon.cola.platform.tianquan.shoubing.admin.token.repository;

/** Published after a signing key row changes, within the writer's transaction. */
public record OAuthSigningKeyChanged(long storagePartitionId, String kid) { }
