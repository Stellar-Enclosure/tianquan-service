package top.egon.cola.platform.tianquan.common;

import java.util.List;

public record TianquanPageData<T>(
        List<T> records,
        TianquanPageMeta page
) {
    public static <T> TianquanPageData<T> of(List<T> records, long total, TianquanPageQuery query) {
        List<T> safeRecords = records == null ? List.of() : List.copyOf(records);
        return new TianquanPageData<>(
                safeRecords,
                TianquanPageMeta.of(total, query.pageNo(), query.pageSize())
        );
    }

    public static <T> TianquanPageData<T> slice(List<T> allFiltered, TianquanPageQuery query) {
        List<T> list = allFiltered == null ? List.of() : allFiltered;
        long total = list.size();
        int from = Math.min(query.offset(), list.size());
        int to = Math.min(from + query.pageSize(), list.size());
        List<T> sub = from >= to ? List.of() : List.copyOf(list.subList(from, to));
        return of(sub, total, query);
    }
}
