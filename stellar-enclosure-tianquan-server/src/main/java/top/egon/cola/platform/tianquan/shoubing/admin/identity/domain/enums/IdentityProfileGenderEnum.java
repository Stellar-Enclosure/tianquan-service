package top.egon.cola.platform.tianquan.shoubing.admin.identity.domain.enums;

import com.baomidou.mybatisplus.annotation.EnumValue;
import com.fasterxml.jackson.annotation.JsonValue;
import lombok.Getter;
import lombok.RequiredArgsConstructor;

@Getter
@RequiredArgsConstructor
public enum IdentityProfileGenderEnum {
    MALE("MALE"),
    FEMALE("FEMALE"),
    UNDISCLOSED("UNDISCLOSED");

    @EnumValue
    @JsonValue
    private final String code;
}
