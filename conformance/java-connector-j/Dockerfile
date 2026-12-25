FROM eclipse-temurin:21-jdk
ADD https://repo1.maven.org/maven2/com/mysql/mysql-connector-j/9.1.0/mysql-connector-j-9.1.0.jar /lib/driver.jar
COPY java/Check.java /t/
CMD ["java", "-cp", "/lib/driver.jar", "/t/Check.java", "connector-j"]
