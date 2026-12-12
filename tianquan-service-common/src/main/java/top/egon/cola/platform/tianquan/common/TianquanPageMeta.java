package top.egon.cola.platform.tianquan.common;

public record TianquanPageMeta(
        long total,
        int pageNo,
        int pageSize,
        long pages,
        boolean hasNext,
        boolean hasPrevious
) {
    public static TianquanPageMeta of(long total, int pageNo, int pageSize) {
        long safeTotal = Math.max(0L, total);
        int safePageNo = Math.max(1, pageNo);
        int safePageSize = Math.max(1, pageSize);
        long pages = safeTotal == 0L ? 0L : (safeTotal + safePageSize - 1L) / safePageSize;
        boolean hasPrevious = safePageNo > 1 && pages > 0L;
        boolean hasNext = safePageNo < pages;
        return new TianquanPageMeta(safeTotal, safePageNo, safePageSize, pages, hasNext, hasPrevious);
    }
}
