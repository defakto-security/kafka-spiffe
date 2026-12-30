# Strimzi's Kafka image with the SPIFFE plugins on the broker classpath.
# Build the jar first: mvn -B package
# The base tag is the Strimzi release and the Kafka version it runs, as in the Kafka custom resource.
ARG STRIMZI_KAFKA_IMAGE=quay.io/strimzi/kafka:1.4.0-kafka-4.4.0
FROM ${STRIMZI_KAFKA_IMAGE}

COPY target/kafka-spiffe.jar /opt/kafka/libs/kafka-spiffe.jar
