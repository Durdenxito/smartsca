package com.smartsca;

import com.smartsca.application.port.outbound.IAnalysisRepository;
import java.util.UUID;
import org.junit.jupiter.api.*;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.springframework.boot.SpringApplication;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.jdbc.core.JdbcTemplate;
import tools.jackson.databind.json.JsonMapper;
import static org.junit.jupiter.api.Assertions.*;

@Tag("integration") @TestInstance(TestInstance.Lifecycle.PER_CLASS)
@EnabledIfEnvironmentVariable(named="SMARTSCA_TEST_DB_URL",matches=".+")
class AnalysisMetricsIntegrationTests {
    private final AuthenticatedHttp owner=new AuthenticatedHttp(),other=new AuthenticatedHttp();
    private final JsonMapper json=JsonMapper.builder().build();
    private ConfigurableApplicationContext app;
    @BeforeAll void open() {
        app=SpringApplication.run(SmartScaApplication.class,"--server.port=0","--management.server.port=-1","--smartsca.worker.enabled=false",
            "--smartsca.enrichment.enabled=false","--logging.level.root=WARN","--spring.main.banner-mode=off",
            "--spring.datasource.url="+System.getenv("SMARTSCA_TEST_DB_URL"),"--spring.datasource.username="+System.getenv("SMARTSCA_DB_USER"),
            "--spring.datasource.password="+System.getenv("SMARTSCA_DB_PASSWORD"));
    }
    @AfterAll void close() { if(app!=null)app.close(); }
    @Test void relationalAndLegacyReadsAgreeAndDoNotChangeOriginalSnapshots() throws Exception {
        var value=MetricsFixtures.analysis(UUID.randomUUID(),27,true);
        app.getBean(IAnalysisRepository.class).save(value,owner.owner(app));
        var path="/api/analyses/"+value.id();var jdbc=app.getBean(JdbcTemplate.class);
        var before=jdbc.queryForObject("select vulnerability_snapshot::text from analyses where id=?",String.class,value.id());
        var first=owner.call(app,path+"/metrics",null);assertEquals(200,first.statusCode(),first.body());
        var metrics=json.readTree(first.body());assertEquals(27,metrics.path("findings").asInt());assertEquals(27,metrics.path("dependencies").asInt());
        assertFalse(first.body().contains("rawResponse"));assertFalse(first.body().contains("dependencyGraph"));
        var page=json.readTree(owner.call(app,path+"/findings?severity=critical&offset=20",null).body());
        assertEquals(7,page.path("items").size());assertEquals(27,page.path("total").asInt());
        jdbc.update("delete from analysis_record_state where analysis_id=?",value.id());
        assertEquals(metrics,json.readTree(owner.call(app,path+"/metrics",null).body()));
        assertEquals(before,jdbc.queryForObject("select vulnerability_snapshot::text from analyses where id=?",String.class,value.id()));
    }
    @Test void everyNewRouteIsOwnerScopedIncludingUnassignedHistoricalData() throws Exception {
        var repository=app.getBean(IAnalysisRepository.class);var value=MetricsFixtures.analysis(UUID.randomUUID(),2,true);
        repository.save(value,owner.owner(app));var unassigned=MetricsFixtures.analysis(UUID.randomUUID(),1,true);repository.save(unassigned);
        for(var id:new UUID[]{value.id(),unassigned.id()})for(var suffix:new String[]{"/metrics","/findings","/dependencies","/finding?component=x&vulnerability=x"}) {
            assertEquals(404,other.call(app,"/api/analyses/"+id+suffix,null).statusCode(),suffix);
        }
        assertEquals(400,owner.call(app,"/api/analyses/"+value.id()+"/metrics?scope=test",null).statusCode());
    }
    @Test void dependencyPagesAndFindingDetailsExplainTheFullPopulation() throws Exception {
        var value=MetricsFixtures.analysis(UUID.randomUUID(),51,true);
        app.getBean(IAnalysisRepository.class).save(value,owner.owner(app));
        var path="/api/analyses/"+value.id();
        var first=json.readTree(owner.call(app,path+"/dependencies",null).body());
        assertEquals(51,first.path("total").asInt());assertEquals(50,first.path("items").size());assertEquals(50,first.path("nextOffset").asInt());
        var last=json.readTree(owner.call(app,path+"/dependencies?offset=50",null).body());assertEquals(1,last.path("items").size());assertTrue(last.path("nextOffset").isNull());
        var affected=json.readTree(owner.call(app,path+"/dependencies?affected=true&scope=runtime",null).body());assertEquals(51,affected.path("total").asInt());
        var component=java.net.URLEncoder.encode(MetricsFixtures.component("lib-0").purl(),java.nio.charset.StandardCharsets.UTF_8);
        var detail=owner.call(app,path+"/finding?component="+component+"&vulnerability="+MetricsFixtures.CVE,null);
        assertEquals(200,detail.statusCode());assertEquals("2",json.readTree(detail.body()).path("finding").path("fixedVersions").get(0).asString());
        assertEquals(400,owner.call(app,path+"/metrics?epssThreshold=NaN",null).statusCode());
    }
}
