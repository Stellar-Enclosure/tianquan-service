package top.egon.cola.platform.tianquan.common;

public record TianquanPageQuery(
        int pageNo,
        int pageSize
) {
    public static final int DEFAULT_PAGE_NO = 1;
    public static final int DEFAULT_PAGE_SIZE = 10;
    public static final int MAX_PAGE_SIZE = 200;

    public static TianquanPageQuery of(Integer pageNo, Integer pageSize) {
        int resolvedPageNo = pageNo == null || pageNo < 1 ? DEFAULT_PAGE_NO : pageNo;
        int resolvedPageSize = pageSize == null || pageSize < 1
                ? DEFAULT_PAGE_SIZE
                : Math.min(pageSize, MAX_PAGE_SIZE);
        return new TianquanPageQuery(resolvedPageNo, resolvedPageSize);
    }

    public int offset() {
        long raw = (long) (pageNo - 1) * pageSize;
        return raw > Integer.MAX_VALUE ? Integer.MAX_VALUE : (int) raw;
    }
}
