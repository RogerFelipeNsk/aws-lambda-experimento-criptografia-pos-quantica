package store

import (
	"context"
	"errors"
	"fmt"

	"github.com/aws/aws-sdk-go-v2/feature/dynamodb/attributevalue"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"
)

type item struct {
	PK        string `dynamodbav:"pk"`
	SK        string `dynamodbav:"sk"`
	ID        string `dynamodbav:"id"`
	Sub       string `dynamodbav:"sub"`
	Alg       string `dynamodbav:"alg"`
	Role      string `dynamodbav:"role"`
	Body      string `dynamodbav:"body"`
	CreatedAt int64  `dynamodbav:"created_at"`
}

// DynamoDB persists records with pk=SUB#{sub}, sk=ID#{id}.
type DynamoDB struct {
	client    *dynamodb.Client
	tableName string
}

// NewDynamoDB wraps an AWS DynamoDB client.
func NewDynamoDB(client *dynamodb.Client, tableName string) *DynamoDB {
	return &DynamoDB{client: client, tableName: tableName}
}

func (d *DynamoDB) Put(ctx context.Context, rec Record) error {
	it := item{
		PK:        pk(rec.Sub),
		SK:        sk(rec.ID),
		ID:        rec.ID,
		Sub:       rec.Sub,
		Alg:       rec.Alg,
		Role:      rec.Role,
		Body:      rec.Body,
		CreatedAt: rec.CreatedAt,
	}
	av, err := attributevalue.MarshalMap(it)
	if err != nil {
		return fmt.Errorf("store: marshal: %w", err)
	}
	_, err = d.client.PutItem(ctx, &dynamodb.PutItemInput{
		TableName: new(d.tableName),
		Item:      av,
	})
	if err != nil {
		return fmt.Errorf("store: put: %w", err)
	}
	return nil
}

func (d *DynamoDB) Get(ctx context.Context, sub, id string) (Record, error) {
	out, err := d.client.GetItem(ctx, &dynamodb.GetItemInput{
		TableName: new(d.tableName),
		Key: map[string]types.AttributeValue{
			"pk": &types.AttributeValueMemberS{Value: pk(sub)},
			"sk": &types.AttributeValueMemberS{Value: sk(id)},
		},
	})
	if err != nil {
		return Record{}, fmt.Errorf("store: get: %w", err)
	}
	if out.Item == nil {
		return Record{}, ErrNotFound
	}
	var it item
	if err := attributevalue.UnmarshalMap(out.Item, &it); err != nil {
		return Record{}, fmt.Errorf("store: unmarshal: %w", err)
	}
	if it.Sub != sub {
		return Record{}, ErrNotFound
	}
	return Record{
		ID:        it.ID,
		Sub:       it.Sub,
		Alg:       it.Alg,
		Role:      it.Role,
		Body:      it.Body,
		CreatedAt: it.CreatedAt,
	}, nil
}

func pk(sub string) string { return "SUB#" + sub }
func sk(id string) string  { return "ID#" + id }

// IsNotFound reports whether err is or wraps ErrNotFound.
func IsNotFound(err error) bool {
	return errors.Is(err, ErrNotFound)
}
