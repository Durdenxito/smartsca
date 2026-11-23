FROM maven:3.9.9-eclipse-temurin-21 AS build
WORKDIR /src
COPY backend/pom.xml ./
COPY backend/src ./src
RUN mvn -B -ntp -DskipTests package

FROM docker:28.5.2-cli AS dockercli
FROM eclipse-temurin:21-jre-jammy
COPY --from=dockercli /usr/local/bin/docker /usr/local/bin/docker
WORKDIR /app
COPY --from=build /src/target/smartsca-0.0.1-SNAPSHOT.jar /app/smartsca.jar
COPY fixtures /app/fixtures
USER 1000:1000
ENV JAVA_TOOL_OPTIONS="-Djava.io.tmpdir=/shared" SMARTSCA_BIND_ADDRESS=0.0.0.0 SMARTSCA_IMPORTS=/imports SMARTSCA_FIXTURES=/app/fixtures
ENTRYPOINT ["java", "-jar", "/app/smartsca.jar"]
