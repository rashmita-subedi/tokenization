FROM eclipse-temurin:21-jre
RUN useradd -r -u 10001 vault
WORKDIR /app
COPY target/bank-vault-0.1.0.jar app.jar
USER 10001
EXPOSE 8093
ENV SPRING_PROFILES_ACTIVE=prod
ENTRYPOINT ["java","-XX:MaxRAMPercentage=75","-jar","/app/app.jar"]
