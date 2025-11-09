package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"text/tabwriter"

	authorizationv1 "k8s.io/api/authorization/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/clientcmd"
)

func main() {
	var (
		namespace      = flag.String("namespace", "default", "Namespace для проверки")
		user           = flag.String("user", "", "Пользователь/ServiceAccount для проверки")
		kubeconfig     = flag.String("kubeconfig", "", "Путь к kubeconfig файлу")
		checkAll       = flag.Bool("all", false, "Проверить все основные ресурсы")
		checkRBAC      = flag.Bool("rbac", false, "Показать RBAC роли и привязки")
		verb           = flag.String("verb", "list", "Действие для проверки (get, list, create, etc.)")
		resource       = flag.String("resource", "", "Конкретный ресурс для проверки")
	)

	flag.Parse()

	// Конфигурация клиента
	config, err := clientcmd.BuildConfigFromFlags("", getKubeconfigPath(*kubeconfig))
	if err != nil {
		log.Fatalf("Ошибка загрузки kubeconfig: %v", err)
	}

	clientset, err := kubernetes.NewForConfig(config)
	if err != nil {
		log.Fatalf("Ошибка создания клиента: %v", err)
	}

	// Выбор режима работы
	switch {
	case *checkRBAC:
		showRBACInfo(clientset, *namespace)
	case *resource != "":
		checkSpecificPermission(clientset, *namespace, *user, *resource, *verb)
	case *checkAll:
		checkAllPermissions(clientset, *namespace, *user)
	default:
		checkBasicPermissions(clientset, *namespace, *user)
	}
}

func getKubeconfigPath(userPath string) string {
	if userPath != "" {
		return userPath
	}
	if envPath := os.Getenv("KUBECONFIG"); envPath != "" {
		return envPath
	}
	return clientcmd.RecommendedHomeFile
}

func checkBasicPermissions(clientset *kubernetes.Clientset, namespace, user string) {
	fmt.Printf("🔍 Проверка основных прав в namespace: %s\n", namespace)
	if user != "" {
		fmt.Printf("👤 Для пользователя: %s\n", user)
	}
	fmt.Println()

	w := tabwriter.NewWriter(os.Stdout, 0, 0, 3, ' ', 0)
	fmt.Fprintln(w, "РЕСУРС\tДЕЙСТВИЕ\tСТАТУС\tПРИЧИНА")

	basicResources := []struct {
		resource string
		verbs    []string
	}{
		{"pods", []string{"get", "list", "create", "delete"}},
		{"services", []string{"get", "list", "create"}},
		{"deployments", []string{"get", "list", "create"}},
		{"secrets", []string{"get", "list"}},
		{"configmaps", []string{"get", "list", "create"}},
		{"namespaces", []string{"get", "list"}},
	}

	for _, res := range basicResources {
		for _, verb := range res.verbs {
			allowed, reason := checkPermission(clientset, namespace, user, res.resource, verb)
			status := "✅ РАЗРЕШЕНО"
			if !allowed {
				status = "❌ ЗАПРЕЩЕНО"
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", res.resource, verb, status, reason)
		}
	}

	w.Flush()
}

func checkAllPermissions(clientset *kubernetes.Clientset, namespace, user string) {
	fmt.Printf("🔍 Полная проверка прав в namespace: %s\n", namespace)
	if user != "" {
		fmt.Printf("👤 Для пользователя: %s\n", user)
	}
	fmt.Println()

	resources := []string{
		"pods", "services", "deployments", "statefulsets", "daemonsets",
		"replicasets", "jobs", "cronjobs", "secrets", "configmaps",
		"persistentvolumes", "persistentvolumeclaims", "serviceaccounts",
		"roles", "rolebindings", "networkpolicies", "ingresses",
	}

	verbs := []string{"get", "list", "watch", "create", "update", "patch", "delete"}

	w := tabwriter.NewWriter(os.Stdout, 0, 0, 3, ' ', 0)
	fmt.Fprintln(w, "РЕСУРС\tGET\tLIST\tCREATE\tUPDATE\tDELETE")

	for _, resource := range resources {
		fmt.Fprintf(w, "%s", resource)
		for _, verb := range verbs {
			if verb == "watch" || verb == "patch" {
				continue // Упрощаем вывод
			}
			allowed, _ := checkPermission(clientset, namespace, user, resource, verb)
			if allowed {
				fmt.Fprintf(w, "\t✅")
			} else {
				fmt.Fprintf(w, "\t❌")
			}
		}
		fmt.Fprintf(w, "\n")
	}

	w.Flush()
}

func checkSpecificPermission(clientset *kubernetes.Clientset, namespace, user, resource, verb string) {
	allowed, reason := checkPermission(clientset, namespace, user, resource, verb)

	fmt.Printf("🔍 Проверка прав доступа:\n")
	fmt.Printf("   Ресурс:    %s\n", resource)
	fmt.Printf("   Действие:  %s\n", verb)
	fmt.Printf("   Namespace: %s\n", namespace)
	if user != "" {
		fmt.Printf("   Пользователь: %s\n", user)
	}
	fmt.Printf("   Результат: ")
	if allowed {
		fmt.Printf("✅ РАЗРЕШЕНО\n")
	} else {
		fmt.Printf("❌ ЗАПРЕЩЕНО\n")
		fmt.Printf("   Причина: %s\n", reason)
	}
}

func checkPermission(clientset *kubernetes.Clientset, namespace, user, resource, verb string) (bool, string) {
	authClient := clientset.AuthorizationV1()

	if user != "" {
		// Проверка для конкретного пользователя - используем SubjectAccessReview
		sar := &authorizationv1.SubjectAccessReview{
			Spec: authorizationv1.SubjectAccessReviewSpec{
				User: user,
				ResourceAttributes: &authorizationv1.ResourceAttributes{
					Namespace: namespace,
					Verb:      verb,
					Resource:  resource,
				},
			},
		}

		result, err := authClient.SubjectAccessReviews().Create(context.TODO(), sar, metav1.CreateOptions{})
		if err != nil {
			return false, fmt.Sprintf("Ошибка: %v", err)
		}

		return result.Status.Allowed, result.Status.Reason
	} else {
		// Self-subject access review (текущий пользователь) - используем SelfSubjectAccessReview
		sar := &authorizationv1.SelfSubjectAccessReview{
			Spec: authorizationv1.SelfSubjectAccessReviewSpec{
				ResourceAttributes: &authorizationv1.ResourceAttributes{
					Namespace: namespace,
					Verb:      verb,
					Resource:  resource,
				},
			},
		}

		result, err := authClient.SelfSubjectAccessReviews().Create(context.TODO(), sar, metav1.CreateOptions{})
		if err != nil {
			return false, fmt.Sprintf("Ошибка: %v", err)
		}

		return result.Status.Allowed, result.Status.Reason
	}
}

func showRBACInfo(clientset *kubernetes.Clientset, namespace string) {
	fmt.Printf("👑 RBAC информация для namespace: %s\n\n", namespace)

	// Роли в namespace
	fmt.Println("=== ROLES ===")
	roles, err := clientset.RbacV1().Roles(namespace).List(context.TODO(), metav1.ListOptions{})
	if err != nil {
		log.Printf("Ошибка получения roles: %v", err)
	} else {
		for _, role := range roles.Items {
			fmt.Printf("📜 Role: %s\n", role.Name)
			for _, rule := range role.Rules {
				fmt.Printf("   - API Groups: %v\n", rule.APIGroups)
				fmt.Printf("   - Resources: %v\n", rule.Resources)
				fmt.Printf("   - Verbs: %v\n", rule.Verbs)
			}
			fmt.Println()
		}
	}

	// RoleBindings в namespace
	fmt.Println("=== ROLE BINDINGS ===")
	bindings, err := clientset.RbacV1().RoleBindings(namespace).List(context.TODO(), metav1.ListOptions{})
	if err != nil {
		log.Printf("Ошибка получения role bindings: %v", err)
	} else {
		for _, binding := range bindings.Items {
			fmt.Printf("🔗 RoleBinding: %s\n", binding.Name)
			fmt.Printf("   → Role: %s (%s)\n", binding.RoleRef.Name, binding.RoleRef.Kind)
			for _, subject := range binding.Subjects {
				fmt.Printf("   👤 Subject: %s (%s)", subject.Name, subject.Kind)
				if subject.Namespace != "" {
					fmt.Printf(" в namespace %s", subject.Namespace)
				}
				fmt.Println()
			}
			fmt.Println()
		}
	}

	// ClusterRoles (только связанные с namespace)
	fmt.Println("=== CLUSTER ROLES (используемые в namespace) ===")
	clusterRoles, err := clientset.RbacV1().ClusterRoles().List(context.TODO(), metav1.ListOptions{})
	if err != nil {
		log.Printf("Ошибка получения cluster roles: %v", err)
	} else {
		for _, role := range clusterRoles.Items {
			// Показываем только если есть ссылки из нашего namespace
			if isClusterRoleUsedInNamespace(clientset, role.Name, namespace) {
				fmt.Printf("🌐 ClusterRole: %s\n", role.Name)
				for _, rule := range role.Rules {
					fmt.Printf("   - API Groups: %v\n", rule.APIGroups)
					fmt.Printf("   - Resources: %v\n", rule.Resources)
					fmt.Printf("   - Verbs: %v\n", rule.Verbs)
				}
				fmt.Println()
			}
		}
	}
}

func isClusterRoleUsedInNamespace(clientset *kubernetes.Clientset, clusterRole, namespace string) bool {
	// Проверяем RoleBindings
	roleBindings, _ := clientset.RbacV1().RoleBindings(namespace).List(context.TODO(), metav1.ListOptions{})
	for _, binding := range roleBindings.Items {
		if binding.RoleRef.Kind == "ClusterRole" && binding.RoleRef.Name == clusterRole {
			return true
		}
	}

	// Проверяем ClusterRoleBindings
	clusterBindings, _ := clientset.RbacV1().ClusterRoleBindings().List(context.TODO(), metav1.ListOptions{})
	for _, binding := range clusterBindings.Items {
		if binding.RoleRef.Kind == "ClusterRole" && binding.RoleRef.Name == clusterRole {
			// Проверяем, ссылается ли на наш namespace
			for _, subject := range binding.Subjects {
				if subject.Namespace == namespace {
					return true
				}
			}
		}
	}

	return false
}

// CheckCurrentContext проверяет текущий контекст Kubernetes
func CheckCurrentContext() {
	config, err := clientcmd.BuildConfigFromFlags("", getKubeconfigPath(""))
	if err != nil {
		log.Printf("Ошибка загрузки конфигурации: %v", err)
		return
	}

	clientset, err := kubernetes.NewForConfig(config)
	if err != nil {
		log.Printf("Ошибка создания клиента: %v", err)
		return
	}

	// Получаем информацию о кластере
	version, err := clientset.ServerVersion()
	if err != nil {
		log.Printf("Ошибка получения версии: %v", err)
		return
	}

	fmt.Printf("🏠 Текущий кластер: %s\n", version.String())

	// Получаем текущий namespace
	rawConfig, _ := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(
		clientcmd.NewDefaultClientConfigLoadingRules(),
		&clientcmd.ConfigOverrides{},
	).RawConfig()

	currentContext := rawConfig.CurrentContext
	currentNamespace := rawConfig.Contexts[currentContext].Namespace
	if currentNamespace == "" {
		currentNamespace = "default"
	}

	fmt.Printf("📝 Текущий контекст: %s\n", currentContext)
	fmt.Printf("📁 Текущий namespace: %s\n", currentNamespace)
}

// CheckServiceAccountPermissions проверяет права для ServiceAccount
func CheckServiceAccountPermissions(clientset *kubernetes.Clientset, saName, saNamespace string) {
	user := fmt.Sprintf("system:serviceaccount:%s:%s", saNamespace, saName)
	fmt.Printf("🔍 Проверка прав для ServiceAccount: %s\n", user)

	checkBasicPermissions(clientset, saNamespace, user)
}
