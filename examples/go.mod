module github.com/acme/agent

go 1.22

require (
	github.com/gin-gonic/gin v1.9.1
	golang.org/x/crypto v0.21.0
	github.com/old/logrus v1.9.3 // indirect
	github.com/acme/local-fork v0.0.0
	github.com/example/feature v0.3.0-rc.1
	github.com/stretchr/testify v1.8.4
)

require github.com/stretchr/testify v1.8.4

replace github.com/old/logrus => github.com/acme/logrus-fork v1.9.4

replace github.com/acme/local-fork => ../local-fork

replace golang.org/x/net => ./vendor/net
