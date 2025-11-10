# Kubernetes RBAC Testing Utilities
## Набор утилит для тестирования и проверки прав доступа RBAC в Kubernetes.

## Утилиты
k8sperms - Комплексная проверка прав

## Установка и настройка
## Предварительные требования:
#### Kubernetes кластер с доступом через kubectl
#### Go 1.19+ (для компиляции)

## Подготовка к работе

1. Установка RBAC тестовых объектов
Создайте тестовые роли и service accounts для демонстрации:

```
kubectl apply -f yaml/rolesaccs.yaml
kubectl apply -f yaml/accbindings.yaml

```

2. Компиляция утилит

```
go build -o k8sperms
```

3. Использование
```
# Проверка прав текущего пользователя в default namespace
./k8sperms

# Проверка в определенном namespace
./k8sperms -namespace=kube-system

# Просмотр RBAC структуры (может занять некоторое время)
./k8sperms -rbac -namespace=default

# Проверка конкретного пользователя/ServiceAccount
./k8sperms -user="system:serviceaccount:default:pod-reader-sa"

# Проверка конкретного ресурса и действия
./k8sperms -resource=secrets -verb=create

```
