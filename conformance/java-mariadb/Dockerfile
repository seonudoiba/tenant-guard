FROM eclipse-temurin:21-jdk
ADD https://repo1.maven.org/maven2/org/mariadb/jdbc/mariadb-java-client/3.5.1/mariadb-java-client-3.5.1.jar /lib/driver.jar
COPY java/Check.java /t/
CMD ["java", "-cp", "/lib/driver.jar", "/t/Check.java", "mariadb"]
