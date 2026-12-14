package top.egon.cola.platform.tianquan.starter;

import jakarta.validation.Validation;
import org.junit.jupiter.api.Test;
import org.springframework.boot.context.properties.bind.Bindable;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.boot.env.YamlPropertySourceLoader;
import org.springframework.core.env.StandardEnvironment;
import org.springframework.core.io.ClassPathResource;
import org.springframework.core.io.DefaultResourceLoader;
import top.egon.cola.component.common.core.validation.ValidationUtils;
import top.egon.cola.component.common.mybatis.routing.EgonColaRoutingProfileBO.PartitionKeyBO;
import top.egon.cola.component.common.mybatis.sharding.EgonColaShardingProperties;
import top.egon.cola.component.common.mybatis.sharding.bootstrap.EgonColaShardingTopologyValidator;
import top.egon.cola.component.common.mybatis.sharding.bootstrap.EgonColaShardingYamlLoader;
import top.egon.cola.component.common.mybatis.sharding.strategy.EgonColaShardingStrategyFactory;
import top.egon.cola.component.common.mybatis.sharding.strategy.EgonColaSingleTableShardingStrategy;
import top.egon.cola.component.common.mybatis.sharding.strategy.EgonColaStandardTenantIdShardingStrategy;

import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

class TianquanShardingTopologyTest {

    @Test
    void applicationYamlConfiguresDedicatedSingleDatabaseAndTwoShardGroupsTimesFourTables() throws Exception {
        StandardEnvironment environment = new StandardEnvironment();
        new YamlPropertySourceLoader()
                .load("tianquan-application", new ClassPathResource("application.yml"))
                .forEach(environment.getPropertySources()::addLast);

        EgonColaShardingProperties sharding = Binder.get(environment)
                .bind(EgonColaShardingProperties.PREFIX, Bindable.of(EgonColaShardingProperties.class))
                .get();

        assertThat(sharding.getDataSources())
                .extracting(EgonColaShardingProperties.PhysicalDataSourceProperties::logicalName)
                .containsExactly("tianquan_single", "tianquan_0", "tianquan_1");

        try (var validatorFactory = Validation.buildDefaultValidatorFactory()) {
            ValidationUtils validationUtils = new ValidationUtils(validatorFactory.getValidator());
            EgonColaShardingStrategyFactory strategyFactory = new EgonColaShardingStrategyFactory(
                    validationUtils,
                    Map.of(
                            "SINGLE", new EgonColaSingleTableShardingStrategy(),
                            "STANDARD_TENANT_ID", new EgonColaStandardTenantIdShardingStrategy()
                    )
            );
            EgonColaShardingYamlLoader yamlLoader = new EgonColaShardingYamlLoader(
                    strategyFactory, new DefaultResourceLoader(), environment);
            EgonColaShardingTopologyValidator topologyValidator = new EgonColaShardingTopologyValidator(validationUtils);
            var topology = topologyValidator.validate(sharding, yamlLoader.load(sharding));

            PartitionKeyBO key = new PartitionKeyBO(0, 0);
            for (String shardedTable : List.of(
                    "tq_org", "tq_dept", "tq_position", "tq_emp_no_rule",
                    "tq_region", "tq_region_level", "tq_announcement",
                    "tq_login_log", "tq_operation_log", "tq_tenant_bootstrap_event",
                    "tq_user_page_star", "tq_user_page_recent")) {
                var nodes = topology.profiles().get(shardedTable).actualNodes().get(key);
                assertThat(nodes).as(shardedTable).hasSize(8);
                assertThat(nodes.get(0).group()).isEqualTo("tianquan_0");
                assertThat(nodes.get(0).table()).isEqualTo(shardedTable + "_t0");
                assertThat(nodes.get(3).group()).isEqualTo("tianquan_0");
                assertThat(nodes.get(3).table()).isEqualTo(shardedTable + "_t3");
                assertThat(nodes.get(4).group()).isEqualTo("tianquan_1");
                assertThat(nodes.get(4).table()).isEqualTo(shardedTable + "_t4");
                assertThat(nodes.get(7).group()).isEqualTo("tianquan_1");
                assertThat(nodes.get(7).table()).isEqualTo(shardedTable + "_t7");
            }
            assertThat(topology.profiles().get("tq_tenant").actualNodes().get(key).getFirst().group())
                    .isEqualTo("tianquan_single");
            assertThat(topology.profiles().get("tq_user").actualNodes().get(key).getFirst().group())
                    .isEqualTo("tianquan_single");
        }
    }
}
