# SPDX-License-Identifier: MIT
FROM maven:3.9-eclipse-temurin-21@sha256:99e61abcff91a9b1333463bd8451fb18495d6eba9250ac66a338b518f8278320 AS build
WORKDIR /src
COPY pom.xml .
COPY src ./src
RUN mvn -B -q package -DskipTests

FROM eclipse-temurin:21-jre@sha256:29a28010cbba870b62ada5c495c258393aef8476c9ba886059de4901024bbd6b
WORKDIR /app
COPY --from=build /src/target/dmn-kie-service-2.0.0.jar /app/dmn-kie-service.jar
USER 10001:10001
EXPOSE 8081
ENTRYPOINT ["java", "-Xmx384m", "-jar", "/app/dmn-kie-service.jar"]
