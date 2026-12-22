package com.mileworks.security.mapper;

import com.baomidou.mybatisplus.core.mapper.BaseMapper;
import com.mileworks.security.entity.SecUser;
import org.apache.ibatis.annotations.Mapper;

@Mapper
public interface SecUserMapper extends BaseMapper<SecUser> {
}
