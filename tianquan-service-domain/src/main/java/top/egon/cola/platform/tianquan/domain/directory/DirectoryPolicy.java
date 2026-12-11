package top.egon.cola.platform.tianquan.domain.directory;

import top.egon.cola.platform.tianquan.common.TianquanBizException;

import java.time.LocalDate;
import java.time.format.DateTimeFormatter;
import java.util.Set;

/**
 * Pure domain policies for Position sequence/grade rules and Employee Number formatting.
 */
public final class DirectoryPolicy {

    public static final Set<String> BASIC_GRADES = Set.of("P1", "P2", "P3", "P4", "P5", "P6", "P7", "P8", "P9");
    public static final Set<String> MGMT_GRADES = Set.of("M1", "M2", "M3", "M4", "M5", "M6", "M7", "M8", "M9");

    private DirectoryPolicy() {}

    public static void validatePositionSequenceGrade(String sequence, String grade) {
        if ("BASIC".equals(sequence) && !BASIC_GRADES.contains(grade)) {
            throw TianquanBizException.badRequest("基本序列职级必须为 P1 - P9");
        }
        if ("MANAGEMENT".equals(sequence) && !MGMT_GRADES.contains(grade)) {
            throw TianquanBizException.badRequest("管理序列职级必须为 M1 - M9（一般自 P6 起迈入管理序列）");
        }
    }

    public static String formatEmpNo(String prefix, String dateFormat, int seqLength, int nextSeq) {
        String datePart = "";
        if ("YYYY".equals(dateFormat)) datePart = LocalDate.now().format(DateTimeFormatter.ofPattern("yyyy"));
        else if ("YYYYMM".equals(dateFormat)) datePart = LocalDate.now().format(DateTimeFormatter.ofPattern("yyyyMM"));
        else if ("YYYYMMDD".equals(dateFormat)) datePart = LocalDate.now().format(DateTimeFormatter.ofPattern("yyyyMMdd"));
        return prefix + datePart + String.format("%0" + seqLength + "d", nextSeq);
    }
}
