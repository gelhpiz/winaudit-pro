pipeline {
    agent any
    stages {
        stage('Checkout') {
            steps { checkout scm }
        }
        stage('Build Docker Image') {
            steps {
                script {
                    docker.build("winaudit-pro:${env.BUILD_ID}")
                }
            }
        }
        stage('Audit Example') {
            steps {
                script {
                    docker.image("winaudit-pro:${env.BUILD_ID}").inside {
                        sh '''python -m src.main --host ${TARGET_HOST} --user ${TARGET_USER} --password ${TARGET_PASS} --output report.html'''
                    }
                }
            }
        }
        stage('Archive Report') {
            steps {
                archiveArtifacts artifacts: 'reports/*.html', fingerprint: true
            }
        }
    }
    post {
        always { cleanWs() }
    }
}
