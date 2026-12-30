# SPDX-License-Identifier: MIT
FROM maven:3.9-eclipse-temurin-21 AS build
WORKDIR /src
COPY pom.xml .
COPY src ./src
RUN mvn -B -q package -DskipTests

FROM eclipse-temurin:21-jre
WORKDIR /app
COPY --from=build /src/target/dmn-kie-service-2.0.0.jar /app/dmn-kie-service.jar
USER 10001:10001
EXPOSE 8081
ENTRYPOINT ["java", "-Xmx384m", "-jar", "/app/dmn-kie-service.jar"]
